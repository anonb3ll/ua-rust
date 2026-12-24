package rate

type Rate struct{}

func (r Rate) Count() int { return 1 }

func Convert(n int) int { return n * Limit() }

func Limit() int { return 2 }
