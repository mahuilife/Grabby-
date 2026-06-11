package capture

import "time"

// Event 表示一次抓包结果。
type Event struct {
	Time            time.Time
	Host            string
	Port            int
	Method          string
	Path            string
	RequestHeaders  string
	RequestBody     string
	ResponseStatus  string
	ResponseHeaders string
	ResponseBody    string
}

// Listener 抓包回调接口。
type Listener interface {
	OnCapture(event Event)
	OnLog(msg string)
}

// FuncListener 函数式 Listener 实现。
type FuncListener struct {
	CaptureFn func(Event)
	LogFn     func(string)
}

func (f FuncListener) OnCapture(event Event) {
	if f.CaptureFn != nil {
		f.CaptureFn(event)
	}
}

func (f FuncListener) OnLog(msg string) {
	if f.LogFn != nil {
		f.LogFn(msg)
	}
}
