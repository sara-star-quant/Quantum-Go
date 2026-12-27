package tunnel

// HandshakeLoadObserver is an optional extension of RateLimitObserver. When the observer set in
// TransportConfig.RateLimitObserver also implements it, the stream Listener reports the slots
// MaxPendingHandshakes limits (a connection mid-handshake, or finished and waiting for Accept)
// and when it sheds a connection because every slot is taken. The calls are events, so an
// observer keeps an exact gauge by adding on start and subtracting on finish, and the gauge
// never exceeds the limit. A decorator that wraps an observer must forward these methods too,
// or the load events are lost. The calls run on the accept path, so they must not block.
// Stream listeners only: the datagram transport does not report them.
type HandshakeLoadObserver interface {
	// OnHandshakeStarted is called when a connection takes a handshake slot.
	OnHandshakeStarted()
	// OnHandshakeFinished is called when that handshake ends, whatever its outcome.
	OnHandshakeFinished()
	// OnHandshakeShed is called when a connection is closed on arrival because every slot is taken.
	OnHandshakeShed(remoteIP string)
}

// AcceptRetryObserver is an optional extension of RateLimitObserver. When the observer set in
// TransportConfig.RateLimitObserver also implements it, the stream Listener reports that it
// could not accept for now (for want of a file descriptor, say) before it tries again. A
// decorator that wraps an observer must forward this method too.
type AcceptRetryObserver interface {
	// OnAcceptRetry runs when a run of such errors begins. At a descriptor limit runs can
	// follow each other closely, so throttle any logging. It must not block.
	OnAcceptRetry(err error)
}

// RateLimitObserver receives notifications when rate limits are hit.
type RateLimitObserver interface {
	// OnConnectionRateLimit is called when a connection is rejected due to per-IP limits.
	OnConnectionRateLimit(remoteIP string)
	// OnHandshakeRateLimit is called when the global or per-address limit rejects a handshake.
	OnHandshakeRateLimit(remoteIP string)
}
