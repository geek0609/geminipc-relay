package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

type appConfig struct {
	Port                string
	DBPath              string
	BaseDomain          string
	APIBaseURL          string
	GoogleClientID      string
	GoogleClientSecret  string
	CFAccountID         string
	CFZoneID            string
	CFAPIToken          string
	ServerSalt          string
	CookieSecret        string
	MaxMachinesPerUser  int
	MaxActiveDNSRecords int
	IdleReapDays        int
	OperatorName        string
	ContactEmail        string
	AllowedEmails       map[string]bool // nil allows everyone
}

func loadConfig() (appConfig, error) {
	cfg := appConfig{
		Port:                envOr("PORT", "8080"),
		DBPath:              envOr("DB_PATH", "/data/relay.db"),
		BaseDomain:          strings.TrimSpace(os.Getenv("BASE_DOMAIN")),
		APIBaseURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("API_BASE_URL")), "/"),
		GoogleClientID:      strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")),
		GoogleClientSecret:  strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")),
		CFAccountID:         strings.TrimSpace(os.Getenv("CF_ACCOUNT_ID")),
		CFZoneID:            strings.TrimSpace(os.Getenv("CF_ZONE_ID")),
		CFAPIToken:          strings.TrimSpace(os.Getenv("CF_API_TOKEN")),
		ServerSalt:          strings.TrimSpace(os.Getenv("SERVER_SALT")),
		CookieSecret:        strings.TrimSpace(os.Getenv("COOKIE_SECRET")),
		MaxMachinesPerUser:  envInt("MAX_MACHINES_PER_USER", 3),
		MaxActiveDNSRecords: envInt("MAX_ACTIVE_DNS_RECORDS", 190),
		IdleReapDays:        envInt("IDLE_REAP_DAYS", defaultIdleReapDays),
		OperatorName:        strings.TrimSpace(os.Getenv("OPERATOR_NAME")),
		ContactEmail:        strings.TrimSpace(os.Getenv("CONTACT_EMAIL")),
	}
	var missing []string
	for name, val := range map[string]string{
		"BASE_DOMAIN":          cfg.BaseDomain,
		"API_BASE_URL":         cfg.APIBaseURL,
		"GOOGLE_CLIENT_ID":     cfg.GoogleClientID,
		"GOOGLE_CLIENT_SECRET": cfg.GoogleClientSecret,
		"CF_ACCOUNT_ID":        cfg.CFAccountID,
		"CF_ZONE_ID":           cfg.CFZoneID,
		"CF_API_TOKEN":         cfg.CFAPIToken,
		"SERVER_SALT":          cfg.ServerSalt,
		"COOKIE_SECRET":        cfg.CookieSecret,
	} {
		if val == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return cfg, fmt.Errorf("missing required env vars: %s", strings.Join(missing, ", "))
	}
	var err error
	cfg.AllowedEmails, err = parseAllowedEmails(os.Getenv("ALLOWED_EMAILS"))
	return cfg, err
}

// ASCII only, and no quotes or wildcards, so that a mistake stops the relay instead of never matching anyone.
var validEmail = regexp.MustCompile(`^[a-zA-Z0-9.!#$%&'+/=?^_{|}~-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z0-9-]+$`)

// parseAllowedEmails returns nil, which allows everyone, only for an empty setting.
func parseAllowedEmails(list string) (map[string]bool, error) {
	if list == "" {
		return nil, nil
	}
	allowed := map[string]bool{}
	for i, entry := range strings.Split(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// The entry itself stays out of the message, because logs contain no email addresses.
		if !validEmail.MatchString(entry) {
			return nil, fmt.Errorf("ALLOWED_EMAILS: entry %d is not an email address; write addresses without quotes and separate them with commas", i+1)
		}
		allowed[normalizeEmail(entry)] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("ALLOWED_EMAILS is set but contains no email address; add one, or remove the setting to allow everyone")
	}
	return allowed, nil
}

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil && v > 0 {
		return v
	}
	return fallback
}

func main() {
	if err := runMain(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func runMain(args []string) error {
	if len(args) > 0 && args[0] == "admin" {
		return runAdmin(args[1:])
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	store, err := OpenStore(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open db %s: %w", cfg.DBPath, err)
	}
	defer store.Close()

	cf := NewCloudflareHTTPClient(cfg.CFAccountID, cfg.CFZoneID, cfg.CFAPIToken)
	prov := NewProvisioner(store, cf, ProvisionConfig{
		BaseDomain:          cfg.BaseDomain,
		ServerSalt:          cfg.ServerSalt,
		MaxMachinesPerUser:  cfg.MaxMachinesPerUser,
		MaxActiveDNSRecords: cfg.MaxActiveDNSRecords,
		IdleReapDays:        cfg.IdleReapDays,
	})
	google := NewGoogleOIDC(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.APIBaseURL+"/auth/google/callback")
	srv := NewServer(store, prov, google, cfg.APIBaseURL, cfg.CookieSecret)
	srv.site = siteInfo{Operator: cfg.OperatorName, Contact: cfg.ContactEmail}
	srv.allowedEmails = cfg.AllowedEmails
	if cfg.AllowedEmails == nil {
		log.Print("any Google account can sign in; set ALLOWED_EMAILS to restrict it")
	} else {
		log.Printf("ALLOWED_EMAILS: %d address(es) can sign in", len(cfg.AllowedEmails))
	}
	if !srv.site.hasPolicy() {
		log.Print("warning: set OPERATOR_NAME and CONTACT_EMAIL to publish the privacy policy and terms")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Background maintenance: purge expired login sessions and finish failed cleanups every 15m, and reap idle tunnels every 6h.
	go func() {
		sessionTick := time.NewTicker(15 * time.Minute)
		reapTick := time.NewTicker(6 * time.Hour)
		defer sessionTick.Stop()
		defer reapTick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sessionTick.C:
				if n, err := store.DeleteExpiredAuthSessions(ctx, time.Now().UTC().Add(-1*time.Hour)); err != nil {
					log.Printf("could not delete expired auth sessions: %v", err)
				} else if n > 0 {
					log.Printf("cleaned %d expired auth sessions", n)
				}
				if err := prov.CleanUp(ctx); err != nil {
					log.Printf("cleanup will be retried: %v", err)
				}
			case <-reapTick.C:
				if n, err := prov.ReapIdle(ctx); err != nil {
					log.Printf("idle reaper finished with error (reaped=%d): %v", n, err)
				} else if n > 0 {
					log.Printf("idle reaper freed %d stale machines", n)
				}
			}
		}
	}()

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("geminipc-relay listening on :%s (api=%s base=%s cap=%d/user max_dns=%d reap=%dd)",
			cfg.Port, cfg.APIBaseURL, cfg.BaseDomain, cfg.MaxMachinesPerUser, cfg.MaxActiveDNSRecords, cfg.IdleReapDays)
		if err := httpSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Println("shutting down...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

func listMachines(ctx context.Context, store *Store, maxDNS int, w io.Writer) error {
	rows, err := store.ListAllMachines(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "EMAIL\tDISABLED\tHOSTNAME\tSTATUS\tLABEL\tLAST_CONNECTED")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%v\t%s\t%s\t%s\t%s\n", r.Email, r.UserDisabled, r.Hostname, r.Status, r.MachineLabel, r.LastConnectedAt)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	n, err := store.CountDNSRecords(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "\n%d of %d DNS records in use\n", n, maxDNS)
	return err
}

func runAdmin(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: geminipc-relay admin <list|ban <email|hostname>|unban <email|ban-id>|delete-user <email|hostname>|set-limit <email> <n>|reap>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	store, err := OpenStore(cfg.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()

	cf := NewCloudflareHTTPClient(cfg.CFAccountID, cfg.CFZoneID, cfg.CFAPIToken)
	prov := NewProvisioner(store, cf, ProvisionConfig{
		BaseDomain:          cfg.BaseDomain,
		ServerSalt:          cfg.ServerSalt,
		MaxMachinesPerUser:  cfg.MaxMachinesPerUser,
		MaxActiveDNSRecords: cfg.MaxActiveDNSRecords,
		IdleReapDays:        cfg.IdleReapDays,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	switch args[0] {
	case "list":
		return listMachines(ctx, store, cfg.MaxActiveDNSRecords, os.Stdout)
	case "ban":
		if len(args) != 2 {
			return errors.New("usage: geminipc-relay admin ban <email|hostname>")
		}
		email, n, err := prov.BanTarget(ctx, args[1])
		if err != nil {
			return err
		}
		fmt.Printf("Banned %s and tore down %d machine(s).\n", email, n)
		return nil
	case "unban":
		if len(args) != 2 {
			return errors.New("usage: geminipc-relay admin unban <email|ban-id>")
		}
		if strings.HasPrefix(args[1], "ban-") {
			if err := store.RemoveBan(ctx, args[1]); err != nil {
				return err
			}
			fmt.Printf("Removed %s.\n", args[1])
			return nil
		}
		u, err := store.GetUserByEmail(ctx, args[1])
		if err != nil {
			return err
		}
		if err := store.SetUserDisabled(ctx, u.GoogleSub, false); err != nil {
			return err
		}
		fmt.Printf("Unbanned %s.\n", u.Email)
		return nil
	case "delete-user":
		if len(args) != 2 {
			return errors.New("usage: geminipc-relay admin delete-user <email|hostname>")
		}
		u, err := prov.FindUser(ctx, args[1])
		if err != nil {
			return err
		}
		if err := store.MarkUserDeleting(ctx, u.GoogleSub); err != nil {
			return err
		}
		if u.DisabledAt != "" {
			fmt.Printf("This account stays banned as %s. To lift that later: admin unban %s\n", prov.BanID(u.GoogleSub), prov.BanID(u.GoogleSub))
		}
		if err := prov.FinishDeletion(ctx, u.GoogleSub); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("signed out %s, but its data is not deleted yet; the running relay retries every 15 minutes: %w", u.Email, err)
		}
		fmt.Printf("Deleted %s.\n", u.Email)
		return nil
	case "set-limit":
		if len(args) != 3 {
			return errors.New("usage: geminipc-relay admin set-limit <email> <max_machines>")
		}
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 1 {
			return errors.New("limit must be a positive integer")
		}
		u, err := store.GetUserByEmail(ctx, args[1])
		if err != nil {
			return err
		}
		if err := store.SetUserMaxMachines(ctx, u.GoogleSub, n); err != nil {
			return err
		}
		fmt.Printf("Set machine limit for %s to %d.\n", u.Email, n)
		return nil
	case "reap":
		n, err := prov.ReapIdle(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("Reaped %d idle machine(s).\n", n)
		return nil
	default:
		return fmt.Errorf("unknown admin command %q", args[0])
	}
}
