package upstream

type Failure struct {
	Message    string
	Dispatched bool
	Retryable  bool
}

func (f *Failure) Error() string { return f.Message }
