package wire

func (f *ResetStreamFrame) isResetStreamAt() bool {
	return f.IsResetStreamAt || f.ReliableSize > 0
}
