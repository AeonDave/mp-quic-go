package http3

// writeInformationalHeader writes the HEADERS frame of an informational response.
// WriteHeader can't return an error, so the frame is dropped if writing fails.
// However, if it was partially written, the rest of it needs to be written before any other frame.
func (w *responseWriter) writeInformationalHeader(status int) {
	header, err := w.encodeHeader(status)
	if err != nil {
		return
	}
	unfinished := len(w.informationalBuf)
	buf := append(w.informationalBuf, header...)
	n, _ := w.str.writeUnframed(buf)
	if n > unfinished {
		w.informationalBuf = buf[n:]
	} else {
		w.informationalBuf = buf[n:unfinished]
	}
}
