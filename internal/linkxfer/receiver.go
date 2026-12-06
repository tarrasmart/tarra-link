package linkxfer

import (
	"sync"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// Receiver is the receiving side on one connection: it answers `transfer.offer`, writes each file stream, gives the
// bytes back as credit once written, and reports `transfer.progress` every 1 MB synced and after the SHA-256 check.
// A stream that ends early keeps its part for the sender's resume.
type Receiver struct {
	Inbox  *Inbox
	Device string
	// Send sends one frame on the connection.
	Send func(linkmux.Frame) error
	// OnRelay is true while the connection runs on the relay.
	OnRelay func() bool
	// Released frees a stream ID on the connection's side.
	Released func(stream uint32)

	mu   sync.Mutex
	open map[uint32]*openFile
}

type openFile struct {
	transferID  string
	file        Offered
	in          *Incoming
	unconfirmed int64
}

// Offer answers a `transfer.offer` request.
func (r *Receiver) Offer(m map[string]any) (map[string]any, error) {
	id, _ := m["transferId"].(string)
	if id == "" || len(id) > maxTransferID {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "transferId")
	}
	list, err := linkcodec.Arr(m, "files")
	if err != nil {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "files")
	}
	files := make([]Offered, 0, len(list))
	for _, v := range list {
		fm, ok := v.(map[string]any)
		if !ok {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "file")
		}
		o, err := ParseOffered(fm)
		if err != nil {
			return nil, err
		}
		files = append(files, o)
	}
	answers, err := r.Inbox.Offer(r.Device, id, files)
	if err != nil {
		return nil, err
	}
	docs := make([]any, len(answers))
	for i, a := range answers {
		docs[i] = a.Doc()
	}
	return map[string]any{"files": docs}, nil
}

// Open handles a file stream's OPEN.
func (r *Receiver) Open(stream uint32, m map[string]any) {
	id, _ := m["transferId"].(string)
	o, err := ParseOffered(m)
	if err != nil || id == "" {
		r.reset(stream, linkcodec.CodeMalformed)
		return
	}
	if r.OnRelay != nil && r.OnRelay() && o.Size > RelayMax {
		r.reset(stream, CodeTooLarge)
		return
	}
	offset, err := linkcodec.Int(m, "offset")
	if err != nil {
		offset = 0
	}
	in, err := r.Inbox.Open(r.Device, id, o, offset)
	if err != nil {
		r.reset(stream, linkcodec.CodeOf(err))
		return
	}
	f := &openFile{transferID: id, file: o, in: in}
	r.mu.Lock()
	if r.open == nil {
		r.open = map[uint32]*openFile{}
	}
	r.open[stream] = f
	r.mu.Unlock()
	if in.Written == o.Size {
		r.finish(stream, f)
	}
}

// Owns reports whether stream is a file stream here.
func (r *Receiver) Owns(stream uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.open[stream]
	return ok
}

// Data handles DATA on a file stream.
func (r *Receiver) Data(stream uint32, p []byte) {
	r.mu.Lock()
	f := r.open[stream]
	r.mu.Unlock()
	if f == nil {
		return
	}
	if len(p) > Chunk {
		r.drop(stream, CodeTooLarge)
		return
	}
	if err := f.in.Write(p); err != nil {
		r.drop(stream, linkcodec.CodeOf(err))
		return
	}
	_ = r.Send(linkmux.Credit(stream, uint32(len(p))))
	f.unconfirmed += int64(len(p))
	switch {
	case f.in.Written == f.file.Size:
		r.finish(stream, f)
	case f.unconfirmed >= ConfirmEvery:
		f.unconfirmed = 0
		r.progress(Progress{TransferID: f.transferID, Name: f.file.Name, Confirmed: f.in.Sync()})
	}
}

// Closed is the sender's CLOSE or RESET, or the connection's end: the part stays.
func (r *Receiver) Closed(stream uint32) {
	r.mu.Lock()
	f := r.open[stream]
	delete(r.open, stream)
	r.mu.Unlock()
	r.release(stream)
	if f != nil {
		f.in.Pause()
	}
}

// CloseAll ends every file stream of the connection.
func (r *Receiver) CloseAll() {
	r.mu.Lock()
	ids := make([]uint32, 0, len(r.open))
	for id := range r.open {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.Closed(id)
	}
}

func (r *Receiver) finish(stream uint32, f *openFile) {
	r.mu.Lock()
	delete(r.open, stream)
	r.mu.Unlock()
	// The hash of a large file takes a while: the connection's other streams keep flowing meanwhile.
	go func() {
		ok, err := f.in.Finish()
		if err != nil {
			r.reset(stream, CodeInternal)
			return
		}
		if ok {
			r.progress(Progress{TransferID: f.transferID, Name: f.file.Name, Confirmed: f.file.Size, Done: true})
		} else {
			r.progress(Progress{TransferID: f.transferID, Name: f.file.Name, Damaged: true})
		}
		_ = r.Send(linkmux.Frame{Type: linkmux.TypeClose, Stream: stream})
		r.release(stream)
	}()
}

func (r *Receiver) drop(stream uint32, code string) {
	r.mu.Lock()
	f := r.open[stream]
	delete(r.open, stream)
	r.mu.Unlock()
	if f != nil {
		f.in.Pause()
	}
	r.reset(stream, code)
}

func (r *Receiver) progress(p Progress) {
	_ = r.Send(linkmux.Frame{Type: linkmux.TypeData, Stream: linkmux.ControlStream, Payload: linkcodec.JCS(p.Doc())})
}

func (r *Receiver) reset(stream uint32, code string) {
	_ = r.Send(linkmux.Frame{Type: linkmux.TypeReset, Stream: stream, Payload: linkcodec.JCS(map[string]any{"code": code})})
	r.release(stream)
}

func (r *Receiver) release(stream uint32) {
	if r.Released != nil {
		r.Released(stream)
	}
}
