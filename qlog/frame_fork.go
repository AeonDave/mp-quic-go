package qlog

import (
	"encoding/hex"

	"github.com/AeonDave/mp-quic-go/qlogwriter/jsontext"
)

// An UnknownFrame is a frame without a qlog definition,
// for example a frame of a private extension, or a frame sent using Conn.QueueRawFrame.
type UnknownFrame struct {
	FrameType uint64
}

func encodePathAbandonFrame(enc *jsontext.Encoder, f *PathAbandonFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("path_abandon"))
	h.WriteToken(jsontext.String("path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.PathID)))
	h.WriteToken(jsontext.String("error_code"))
	if errName := transportError(f.ErrorCode).String(); len(errName) > 0 {
		h.WriteToken(jsontext.String(errName))
	} else {
		h.WriteToken(jsontext.Uint(uint64(f.ErrorCode)))
	}
	h.WriteToken(jsontext.String("raw_error_code"))
	h.WriteToken(jsontext.Uint(uint64(f.ErrorCode)))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodePathStatusFrame(enc *jsontext.Encoder, f *PathStatusFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	if f.Backup {
		h.WriteToken(jsontext.String("path_status_backup"))
	} else {
		h.WriteToken(jsontext.String("path_status_available"))
	}
	h.WriteToken(jsontext.String("path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.PathID)))
	h.WriteToken(jsontext.String("path_status_sequence_number"))
	h.WriteToken(jsontext.Uint(f.SequenceNumber))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodePathNewConnectionIDFrame(enc *jsontext.Encoder, f *PathNewConnectionIDFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("path_new_connection_id"))
	h.WriteToken(jsontext.String("path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.PathID)))
	h.WriteToken(jsontext.String("sequence_number"))
	h.WriteToken(jsontext.Uint(f.SequenceNumber))
	h.WriteToken(jsontext.String("retire_prior_to"))
	h.WriteToken(jsontext.Uint(f.RetirePriorTo))
	h.WriteToken(jsontext.String("connection_id"))
	h.WriteToken(jsontext.String(hex.EncodeToString(f.ConnectionID.Bytes())))
	h.WriteToken(jsontext.String("stateless_reset_token"))
	h.WriteToken(jsontext.String(hex.EncodeToString(f.StatelessResetToken[:])))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodePathRetireConnectionIDFrame(enc *jsontext.Encoder, f *PathRetireConnectionIDFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("path_retire_connection_id"))
	h.WriteToken(jsontext.String("path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.PathID)))
	h.WriteToken(jsontext.String("sequence_number"))
	h.WriteToken(jsontext.Uint(f.SequenceNumber))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodeMaxPathIDFrame(enc *jsontext.Encoder, f *MaxPathIDFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("max_path_id"))
	h.WriteToken(jsontext.String("maximum_path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.MaximumPathID)))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodePathsBlockedFrame(enc *jsontext.Encoder, f *PathsBlockedFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("paths_blocked"))
	h.WriteToken(jsontext.String("maximum_path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.MaximumPathID)))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodePathCIDsBlockedFrame(enc *jsontext.Encoder, f *PathCIDsBlockedFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("path_cids_blocked"))
	h.WriteToken(jsontext.String("path_id"))
	h.WriteToken(jsontext.Uint(uint64(f.PathID)))
	h.WriteToken(jsontext.String("next_sequence_number"))
	h.WriteToken(jsontext.Uint(f.NextSequenceNumber))
	h.WriteToken(jsontext.EndObject)
	return h.err
}

// encodeAddAddressFrame encodes an ADD_ADDRESS frame.
// qlog doesn't define this frame. It is logged with the names of its fields.
func encodeAddAddressFrame(enc *jsontext.Encoder, f *AddAddressFrame, redacted *string) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("add_address"))
	h.WriteToken(jsontext.String("address_id"))
	h.WriteToken(jsontext.Uint(f.AddressID))
	h.WriteToken(jsontext.String("sequence_number"))
	h.WriteToken(jsontext.Uint(f.SequenceNumber))
	h.WriteToken(jsontext.String("ip_version"))
	h.WriteToken(jsontext.Uint(uint64(f.IPVersion)))
	h.WriteToken(jsontext.String("ip"))
	if redacted != nil {
		h.WriteToken(jsontext.String(*redacted))
	} else {
		h.WriteToken(jsontext.String(f.GetIPAddress().String()))
		h.WriteToken(jsontext.String("port"))
		h.WriteToken(jsontext.Uint(uint64(f.Port)))
	}
	h.WriteToken(jsontext.EndObject)
	return h.err
}

// encodeObservedAddressFrame encodes an OBSERVED_ADDRESS frame (draft-ietf-quic-address-discovery-01).
// qlog doesn't define this frame. It is logged with the names of its fields.
func encodeObservedAddressFrame(enc *jsontext.Encoder, f *ObservedAddressFrame, redacted *string) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("observed_address"))
	h.WriteToken(jsontext.String("sequence_number"))
	h.WriteToken(jsontext.Uint(f.SequenceNumber))
	h.WriteToken(jsontext.String("ip"))
	if redacted != nil {
		h.WriteToken(jsontext.String(*redacted))
	} else {
		h.WriteToken(jsontext.String(f.Address.Addr().String()))
		h.WriteToken(jsontext.String("port"))
		h.WriteToken(jsontext.Uint(uint64(f.Address.Port())))
	}
	h.WriteToken(jsontext.EndObject)
	return h.err
}

func encodeUnknownFrame(enc *jsontext.Encoder, f *UnknownFrame) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	h.WriteToken(jsontext.String("frame_type"))
	h.WriteToken(jsontext.String("unknown"))
	h.WriteToken(jsontext.String("frame_type_value"))
	h.WriteToken(jsontext.Uint(f.FrameType))
	h.WriteToken(jsontext.EndObject)
	return h.err
}
