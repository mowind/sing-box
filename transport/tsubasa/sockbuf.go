package tsubasa

const (
	udpSocketBuffer = 8 << 20
	minSocketBuffer = 64 << 10
)

type udpSocketBufferSetter interface {
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
}

func growSocketBuffer(setFn func(int) error) int {
	for n := udpSocketBuffer; n >= minSocketBuffer; n = n / 4 * 3 {
		if setFn(n) == nil {
			return n
		}
	}
	return 0
}
