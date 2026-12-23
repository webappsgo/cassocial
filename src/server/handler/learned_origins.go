package handler

import (
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func (rt *Router) learnedURLData(now time.Time) ([]string, []string) {
	if rt == nil || rt.db == nil || rt.cfg == nil {
		return nil, nil
	}
	urlConfig := rt.urlConfig()
	window, err := time.ParseDuration(urlConfig.detection.SampleWindow)
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}

	rt.learnedURLMu.RLock()
	loaded := rt.learnedURLLoaded
	rt.learnedURLMu.RUnlock()
	if urlConfig.detection.LiveReload || !loaded {
		hosts, hostsErr := rt.db.ListLearnedOrigins(now)
		samples, samplesErr := rt.db.ListLearnedOriginSampleRecords(now, window)
		rt.learnedURLMu.Lock()
		if hostsErr == nil {
			rt.learnedURLHosts = append(rt.learnedURLHosts[:0], hosts...)
		}
		if samplesErr == nil {
			rt.learnedURLSamples = append(rt.learnedURLSamples[:0], samples...)
		}
		if hostsErr == nil && samplesErr == nil {
			rt.learnedURLLoaded = true
		}
		rt.learnedURLMu.Unlock()
	}

	rt.learnedURLMu.RLock()
	hosts := append([]string(nil), rt.learnedURLHosts...)
	samples := make([]string, 0, len(rt.learnedURLSamples))
	cutoff := now.Add(-window)
	for _, sample := range rt.learnedURLSamples {
		if !sample.ObservedAt.Before(cutoff) {
			samples = append(samples, sample.Host)
		}
	}
	rt.learnedURLMu.RUnlock()
	return hosts, samples
}

func (rt *Router) learnedOriginsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host := learnedProxyOriginHost(r); host != "" && rt.db != nil && rt.cfg != nil {
			urlConfig := rt.urlConfig()
			learnHost := urlConfig.detection.Learning && rt.shouldLearnProxyDomain(host)
			domains := config.NormalizeDomainList(os.Getenv("DOMAIN"))
			configuredHost := domainAllowed(host, domains, "")
			if !learnHost && !configuredHost {
				next.ServeHTTP(w, r)
				return
			}
			reportedScheme := trustedProxyScheme(r)
			scheme := reportedScheme
			if scheme == "" {
				scheme = config.RememberedProxyScheme()
			}
			if scheme == "" {
				scheme = "https"
			}
			if learnHost {
				window, err := time.ParseDuration(urlConfig.detection.SampleWindow)
				if err != nil || window <= 0 {
					window = 5 * time.Minute
				}
				if err := rt.db.RecordLearnedOriginSample(host, time.Now(), window); err != nil {
					log.Printf("record trusted proxy origin sample: %v", err)
				}
			}
			known := false
			if learned, err := rt.db.ListLearnedOrigins(time.Now()); err == nil {
				for _, existing := range learned {
					if existing == host {
						known = true
						break
					}
				}
			}
			observedAt := time.Now()
			if err := rt.db.RecordLearnedOrigin(host, scheme, observedAt); err != nil {
				log.Printf("record trusted proxy origin: %v", err)
			} else {
				if reportedScheme != "" {
					if err := rt.db.DeleteSetting("trusted_proxy_scheme"); err != nil {
						log.Printf("remove migrated trusted-proxy scheme: %v", err)
					}
					if latest, err := rt.db.LatestLearnedOriginScheme(); err == nil {
						config.SetRememberedProxyScheme(latest)
					}
				}
				if learnHost && !known && urlConfig.detection.LogChanges {
					log.Printf("learned trusted proxy origin %q", host)
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) shouldLearnProxyDomain(host string) bool {
	domains := config.NormalizeDomainList(os.Getenv("DOMAIN"))
	if len(domains) > 1 {
		return false
	}
	if len(domains) == 0 {
		return true
	}
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name != domains[0] && strings.HasSuffix(name, "."+domains[0])
}
