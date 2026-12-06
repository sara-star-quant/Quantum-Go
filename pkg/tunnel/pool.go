package tunnel

import (
	"context"
	"net"
	"sync"
	"time"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

// Pool manages a pool of reusable Tunnel connections.
// It reduces the overhead of establishing new connections by reusing
// existing ones with established sessions.
type Pool struct {
	network string
	address string
	config  PoolConfig

	mu      sync.Mutex
	conns   []*pooledConn // All connections (idle + in-use)
	idle    []*pooledConn // Available connections (LIFO for cache locality)
	waiters []chan *pooledConn
	closed  bool
	pending int // dials in flight that already hold a MaxConns slot
	stats   *PoolStats

	healthCtx    context.Context
	healthCancel context.CancelFunc
	healthWg     sync.WaitGroup
}

// NewPool creates a new connection pool for the given network address.
// The pool is not started until Start is called.
func NewPool(network, address string, config PoolConfig) (*Pool, error) {
	config.applyDefaults()
	if err := config.Validate(); err != nil {
		return nil, err
	}

	return &Pool{
		network: network,
		address: address,
		config:  config,
		conns:   make([]*pooledConn, 0, config.MaxConns),
		idle:    make([]*pooledConn, 0, config.MaxConns),
		waiters: make([]chan *pooledConn, 0),
		stats:   newPoolStats(),
	}, nil
}

// Start initializes the pool and establishes minimum connections.
// It also starts background health checking if configured.
func (p *Pool) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return qerrors.ErrPoolClosed
	}
	p.mu.Unlock()

	// Pre-create minimum connections
	for i := 0; i < p.config.MinConns; i++ {
		pc, err := p.createConn(ctx)
		if err != nil {
			// Log but continue - we'll try again later
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, pc)
		p.idle = append(p.idle, pc)
		p.stats.setTotalCount(int64(len(p.conns)))
		p.stats.setIdleCount(int64(len(p.idle)))
		p.mu.Unlock()
	}

	// Start health checker if configured
	if p.config.HealthCheckInterval > 0 {
		p.healthCtx, p.healthCancel = context.WithCancel(context.Background())
		p.healthWg.Add(1)
		go p.healthChecker()
	}

	return nil
}

// Close closes all connections in the pool and prevents new acquires.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true

	// Cancel health checker
	if p.healthCancel != nil {
		p.healthCancel()
	}

	// Close all waiting channels
	for _, ch := range p.waiters {
		close(ch)
	}
	p.waiters = nil

	// Collect connections to close
	connsToClose := make([]*pooledConn, len(p.conns))
	copy(connsToClose, p.conns)
	p.conns = nil
	p.idle = nil
	p.mu.Unlock()

	// Wait for health checker to stop
	p.healthWg.Wait()

	// Close all connections outside the lock
	p.closeAll(connsToClose, "pool_closed")

	return nil
}

// Acquire gets a connection from the pool, waiting up to WaitTimeout if necessary.
// The returned PoolConn must be released with Release() or closed with Close().
func (p *Pool) Acquire(ctx context.Context) (*PoolConn, error) {
	startTime := time.Now()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, qerrors.ErrPoolClosed
	}

	// Try to get an idle connection
	if pc := p.tryGetIdleLocked(); pc != nil {
		p.mu.Unlock()
		return p.finishAcquire(pc, startTime, true), nil
	}

	// Check if we can create a new connection
	if p.config.MaxConns == 0 || len(p.conns)+p.pending < p.config.MaxConns {
		p.pending++ // reserve the slot so concurrent callers cannot all dial past MaxConns
		p.mu.Unlock()
		return p.createAndAcquire(ctx, startTime)
	}

	// Pool is exhausted, wait for a connection or return error
	return p.waitForConnection(ctx, startTime)
}

// tryGetIdleLocked attempts to get a healthy idle connection. Must hold lock.
// Returns nil if no healthy connection available.
func (p *Pool) tryGetIdleLocked() *pooledConn {
	for len(p.idle) > 0 {
		// Pop from end (LIFO for better cache locality)
		pc := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]

		if p.isHealthy(pc) {
			pc.inUse.Store(true)
			return pc
		}

		// Connection is unhealthy, close it
		p.removeConnLocked(pc)
		p.closeConnAsync(pc, "unhealthy")
	}
	return nil
}

// finishAcquire completes the acquire and returns a PoolConn.
func (p *Pool) finishAcquire(pc *pooledConn, startTime time.Time, fromPool bool) *PoolConn {
	duration := time.Since(startTime)
	p.stats.recordAcquire(duration, fromPool)
	p.notifyAcquire(duration, fromPool)
	return newPoolConn(pc)
}

// waitForConnection waits for a connection to become available or times out.
func (p *Pool) waitForConnection(ctx context.Context, startTime time.Time) (*PoolConn, error) {
	if p.config.WaitTimeout == 0 {
		p.mu.Unlock()
		p.recordTimeout()
		return nil, qerrors.ErrPoolExhausted
	}

	// Create wait channel
	ch := make(chan *pooledConn, 1)
	p.waiters = append(p.waiters, ch)
	p.stats.incrementWaiting()
	p.mu.Unlock()

	timeout := p.effectiveTimeout(ctx)
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case pc, ok := <-ch:
		return p.handleWaitResult(ctx, pc, ok, startTime)
	case <-timer.C:
		return p.handleWaitTimeout(ch, qerrors.ErrPoolTimeout)
	case <-ctx.Done():
		return p.handleWaitTimeout(ch, ctx.Err())
	}
}

// effectiveTimeout returns the smaller of WaitTimeout and context deadline.
func (p *Pool) effectiveTimeout(ctx context.Context) time.Duration {
	timeout := p.config.WaitTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	return timeout
}

// handleWaitResult processes a connection received from wait channel.
// A closed channel means the pool closed; a nil connection means a slot freed up
// and the waiter should try again, which may dial a replacement.
func (p *Pool) handleWaitResult(ctx context.Context, pc *pooledConn, ok bool, startTime time.Time) (*PoolConn, error) {
	p.stats.decrementWaiting()
	if !ok {
		return nil, qerrors.ErrPoolClosed
	}
	if pc == nil {
		return p.Acquire(ctx)
	}

	if !p.isHealthy(pc) {
		p.mu.Lock()
		p.removeConnLocked(pc)
		p.mu.Unlock()
		p.closeConnAsync(pc, "unhealthy")
		return p.Acquire(ctx)
	}

	pc.inUse.Store(true)
	return p.finishAcquire(pc, startTime, true), nil
}

// handleWaitTimeout cleans up after a timeout or context cancellation.
func (p *Pool) handleWaitTimeout(ch chan *pooledConn, err error) (*PoolConn, error) {
	p.mu.Lock()
	p.removeWaiter(ch)
	p.mu.Unlock()
	p.stats.decrementWaiting()
	p.recordTimeout()
	return nil, err
}

// closeConnAsync closes a connection asynchronously and notifies observer.
// closeAll closes the connections side by side and returns when all are closed. Each Close may
// wait on a peer that stopped reading, so one after another those waits would add up.
func (p *Pool) closeAll(conns []*pooledConn, reason string) {
	var wg sync.WaitGroup
	for _, pc := range conns {
		wg.Go(func() {
			_ = pc.tunnel.Close()
			p.notifyConnectionClosed(reason)
		})
	}
	wg.Wait()
}

func (p *Pool) closeConnAsync(pc *pooledConn, reason string) {
	go func() {
		_ = pc.tunnel.Close()
		p.notifyConnectionClosed(reason)
	}()
}

// recordTimeout records an acquire timeout in stats and notifies observer.
func (p *Pool) recordTimeout() {
	p.stats.recordAcquireTimeout()
	if p.config.Observer != nil {
		p.config.Observer.OnAcquireTimeout()
	}
}

// notifyAcquire notifies observer of successful acquire.
func (p *Pool) notifyAcquire(duration time.Duration, fromPool bool) {
	if p.config.Observer != nil {
		p.config.Observer.OnAcquire(duration, fromPool)
	}
}

// notifyConnectionClosed notifies observer of connection close.
func (p *Pool) notifyConnectionClosed(reason string) {
	if p.config.Observer != nil {
		p.config.Observer.OnConnectionClosed(reason)
	}
}

// notifyRelease notifies observer of connection release.
func (p *Pool) notifyRelease() {
	if p.config.Observer != nil {
		p.config.Observer.OnRelease()
	}
}

// notifyConnectionCreated notifies observer of connection creation.
func (p *Pool) notifyConnectionCreated(duration time.Duration) {
	if p.config.Observer != nil {
		p.config.Observer.OnConnectionCreated(duration)
	}
}

// notifyHealthCheck notifies observer of health check result.
func (p *Pool) notifyHealthCheck(healthy bool) {
	if p.config.Observer != nil {
		p.config.Observer.OnHealthCheck(healthy)
	}
}

// notifyPoolStats notifies observer of pool statistics.
func (p *Pool) notifyPoolStats() {
	if p.config.Observer != nil {
		p.mu.Lock()
		snap := p.snapshotLocked()
		p.mu.Unlock()
		p.config.Observer.OnPoolStats(snap)
	}
}

// TryAcquire attempts to get a connection without waiting.
// Returns ErrPoolExhausted if no connection is available.
func (p *Pool) TryAcquire() (*PoolConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()

	// Use a zero WaitTimeout to not wait
	p.mu.Lock()
	origTimeout := p.config.WaitTimeout
	p.config.WaitTimeout = 0
	p.mu.Unlock()

	conn, err := p.Acquire(ctx)

	p.mu.Lock()
	p.config.WaitTimeout = origTimeout
	p.mu.Unlock()

	return conn, err
}

// Stats returns the current pool statistics.
func (p *Pool) Stats() PoolStatsSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotLocked()
}

// snapshotLocked reports the connection gauges from the pool's own lists, which are
// authoritative, instead of the incrementally updated counters. Must hold lock.
func (p *Pool) snapshotLocked() PoolStatsSnapshot {
	snap := p.stats.Snapshot()
	snap.ConnectionsTotal = int64(len(p.conns))
	snap.ConnectionsIdle = int64(len(p.idle))
	snap.ConnectionsInUse = snap.ConnectionsTotal - snap.ConnectionsIdle
	return snap
}

// Size returns the current total number of connections (idle + in-use).
func (p *Pool) Size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// IdleCount returns the current number of idle connections.
func (p *Pool) IdleCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle)
}

// InUseCount returns the current number of in-use connections.
func (p *Pool) InUseCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns) - len(p.idle)
}

// release returns a connection to the pool.
func (p *Pool) release(pc *pooledConn) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		// Pool is closed, just close the connection
		go func() {
			_ = pc.tunnel.Close()
		}()
		return nil
	}

	pc.inUse.Store(false)

	// If unhealthy, close it
	if pc.unhealthy.Load() {
		p.removeConnLocked(pc)
		p.stats.recordConnectionClosed(false)
		p.closeConnAsync(pc, "marked_unhealthy")
		p.wakeWaiterLocked() // capacity freed: let a waiter dial a replacement
		return nil
	}

	// Check if there are waiters
	if len(p.waiters) > 0 {
		ch := p.waiters[0]
		p.waiters = p.waiters[1:]
		pc.inUse.Store(true) // Mark as in use before handing off
		ch <- pc
		return nil
	}

	// Return to idle pool
	p.idle = append(p.idle, pc)
	p.stats.recordRelease()
	p.notifyRelease()

	return nil
}

// createAndAcquire creates a new connection and returns it.
func (p *Pool) createAndAcquire(ctx context.Context, startTime time.Time) (*PoolConn, error) {
	pc, err := p.createConn(ctx)

	p.mu.Lock()
	p.pending--
	if err != nil {
		p.wakeWaiterLocked() // the reserved slot is free again
		p.mu.Unlock()
		return nil, err
	}
	if p.closed {
		p.mu.Unlock()
		_ = pc.tunnel.Close()
		return nil, qerrors.ErrPoolClosed
	}

	pc.inUse.Store(true)
	p.conns = append(p.conns, pc)
	p.stats.setTotalCount(int64(len(p.conns)))
	p.mu.Unlock()

	return p.finishAcquire(pc, startTime, false), nil
}

// wakeWaiterLocked tells the oldest waiter to retry after capacity freed. Must hold lock.
func (p *Pool) wakeWaiterLocked() {
	if len(p.waiters) > 0 {
		ch := p.waiters[0]
		p.waiters = p.waiters[1:]
		ch <- nil
	}
}

// createConn creates a new tunnel connection.
func (p *Pool) createConn(ctx context.Context) (*pooledConn, error) {
	dialStart := time.Now()

	// Create dialer with timeout
	var d net.Dialer
	if p.config.DialTimeout > 0 {
		d.Timeout = p.config.DialTimeout
	}

	conn, err := d.DialContext(ctx, p.network, p.address)
	if err != nil {
		return nil, err
	}

	// Build the session from the transport config, so a pooled connection carries the same PSK,
	// pin and suite policy as a dialed one.
	session, err := initiatorSession(p.config.TransportConfig)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	tun, err := handshakeOver(conn, session, p.config.TransportConfig)
	if err != nil {
		return nil, err
	}

	pc := newPooledConn(tun, p)

	dialDuration := time.Since(dialStart)
	p.stats.recordConnectionCreated(dialDuration)
	p.notifyConnectionCreated(dialDuration)

	return pc, nil
}

// isHealthy performs a quick health check on a connection.
func (p *Pool) isHealthy(pc *pooledConn) bool {
	// Check if marked unhealthy
	if pc.unhealthy.Load() {
		return false
	}

	// Check max lifetime
	if p.config.MaxLifetime > 0 && pc.age() > p.config.MaxLifetime {
		return false
	}

	// Check idle timeout
	if p.config.IdleTimeout > 0 && pc.idleTime() > p.config.IdleTimeout {
		return false
	}

	// Check session state
	session := pc.tunnel.Session()
	if session == nil {
		return false
	}

	state := session.State()
	return state == SessionStateEstablished || state == SessionStateRekeying
}

// removeConnLocked removes a connection from the pool (must hold lock).
func (p *Pool) removeConnLocked(pc *pooledConn) {
	// Remove from conns
	for i, c := range p.conns {
		if c == pc {
			p.conns = append(p.conns[:i], p.conns[i+1:]...)
			break
		}
	}

	// Remove from idle if present
	for i, c := range p.idle {
		if c == pc {
			p.idle = append(p.idle[:i], p.idle[i+1:]...)
			break
		}
	}

	p.stats.setTotalCount(int64(len(p.conns)))
	p.stats.setIdleCount(int64(len(p.idle)))
}

// removeWaiter removes a wait channel from the waiters list.
func (p *Pool) removeWaiter(ch chan *pooledConn) {
	for i, w := range p.waiters {
		if w == ch {
			p.waiters = append(p.waiters[:i], p.waiters[i+1:]...)
			return
		}
	}
}

// healthChecker runs periodic health checks on idle connections.
func (p *Pool) healthChecker() {
	defer p.healthWg.Done()

	ticker := time.NewTicker(p.config.HealthCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.healthCtx.Done():
			return
		case <-ticker.C:
			p.runHealthCheck()
		}
	}
}

// runHealthCheck checks all idle connections and removes unhealthy ones.
func (p *Pool) runHealthCheck() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}

	// Check idle connections
	var unhealthy []*pooledConn
	newIdle := make([]*pooledConn, 0, len(p.idle))

	for _, pc := range p.idle {
		healthy := p.isHealthy(pc)
		p.notifyHealthCheck(healthy)
		p.stats.recordHealthCheck(healthy)

		if healthy {
			newIdle = append(newIdle, pc)
		} else {
			unhealthy = append(unhealthy, pc)
		}
	}

	p.idle = newIdle
	for _, pc := range unhealthy {
		p.removeConnLocked(pc)
	}

	p.stats.setIdleCount(int64(len(p.idle)))
	p.mu.Unlock()

	// Close unhealthy connections outside the lock
	p.closeAll(unhealthy, "health_check_failed")

	// Try to maintain minimum connections
	p.mu.Lock()
	deficit := p.config.MinConns - len(p.conns)
	p.mu.Unlock()

	if deficit > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), p.config.DialTimeout)
		defer cancel()

		for i := 0; i < deficit; i++ {
			pc, err := p.createConn(ctx)
			if err != nil {
				break
			}
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				_ = pc.tunnel.Close()
				return
			}
			p.conns = append(p.conns, pc)
			p.idle = append(p.idle, pc)
			p.stats.setTotalCount(int64(len(p.conns)))
			p.stats.setIdleCount(int64(len(p.idle)))
			p.mu.Unlock()
		}
	}

	// Report stats to observer
	p.notifyPoolStats()
}
