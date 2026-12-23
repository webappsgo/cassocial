package server

import (
	"context"
	"log"
	"time"
)

// startClusterAssetWatcher polls local branding files at the PART 5 five
// second interval and stops with the server's graceful shutdown.
func (s *Server) startClusterAssetWatcher() {
	if s.clusterAssetSyncer == nil || s.clusterAssetCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.clusterAssetCancel = cancel
	s.clusterAssetDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.clusterAssetSyncer.Sync(ctx); err != nil && ctx.Err() == nil {
					log.Printf("WARN: cluster asset synchronization failed: %v", err)
				}
			}
		}
	}()
}
