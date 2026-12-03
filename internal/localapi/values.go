// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/secret"
)

// Limits of PUT /v1/sessions/self/values.
const (
	// MaxSessionValues bounds the values one session registers.
	MaxSessionValues = 1000
	// MaxSessionValuesSize bounds the request body.
	MaxSessionValuesSize = 4 << 20
	maxValueName         = 512
)

// ToolSessionValues is the audit tool name of a registration.
const ToolSessionValues = "session_values"

// ValuesContentType is the framing of PUT /v1/sessions/self/values that
// carries host hints. A daemon that only knows the older framing
// (application/octet-stream, no hints) refuses it, so a newer scrim run never
// has its hints misread.
const ValuesContentType = "application/vnd.scrim.session-values.v2"

// Limits of the host hints of one value.
const (
	maxHints    = 16
	maxHintSize = 255
)

// EncodeValues frames values for PUT /v1/sessions/self/values: for each, the
// name's length as a uvarint, the name, the value's length as a uvarint and
// the value, then (ValuesContentType) the number of hints and each hint
// (Via first, then the hosts) as a length and its bytes. The returned buffer
// holds the values; wipe it after sending.
func EncodeValues(values []NamedValue) ([]byte, error) {
	return encodeValues(values, true)
}

func encodeValues(values []NamedValue, hints bool) ([]byte, error) {
	var out []byte
	var tmp [binary.MaxVarintLen64]byte
	str := func(s string) {
		out = append(out, tmp[:binary.PutUvarint(tmp[:], uint64(len(s)))]...)
		out = append(out, s...)
	}
	for _, v := range values {
		str(v.Name)
		err := v.Value.Expose(func(b []byte) error {
			out = append(out, tmp[:binary.PutUvarint(tmp[:], uint64(len(b)))]...)
			out = append(out, b...)
			return nil
		})
		if err != nil {
			secret.WipeBytes(out)
			return nil, err
		}
		if hints {
			out = append(out, tmp[:binary.PutUvarint(tmp[:], uint64(len(v.Hosts)+1))]...)
			str(v.Via)
			for _, h := range v.Hosts {
				str(h)
			}
		}
	}
	return out, nil
}

// DecodeValues parses EncodeValues framing. Each value is copied into its
// own secret.Value; the caller wipes body.
func DecodeValues(body []byte) ([]NamedValue, error) {
	return decodeValues(body, true)
}

func decodeValues(body []byte, hints bool) ([]NamedValue, error) {
	var out []NamedValue
	fail := func(msg string) ([]NamedValue, error) {
		for _, v := range out {
			v.Value.Wipe()
		}
		return nil, errors.New(msg)
	}
	r := bytes.NewReader(body)
	for r.Len() > 0 {
		if len(out) == MaxSessionValues {
			return fail("more than " + strconv.Itoa(MaxSessionValues) + " values")
		}
		n, err := binary.ReadUvarint(r)
		if err != nil || n > maxValueName || n > uint64(r.Len()) {
			return fail("malformed value name")
		}
		name := make([]byte, n)
		_, _ = io.ReadFull(r, name)
		if !utf8.Valid(name) {
			return fail("value name is not UTF-8")
		}
		n, err = binary.ReadUvarint(r)
		if err != nil || n == 0 || n > uint64(r.Len()) || n > agenttools.MaxValueSize {
			return fail("malformed value")
		}
		off := len(body) - r.Len()
		v := secret.New(body[off : off+int(n)])
		_, _ = r.Seek(int64(n), io.SeekCurrent)
		nv := NamedValue{Name: string(name), Value: v}
		out = append(out, nv)
		if !hints {
			continue
		}
		count, err := binary.ReadUvarint(r)
		if err != nil || count == 0 || count > maxHints+1 {
			return fail("malformed host hints")
		}
		for i := range count {
			n, err := binary.ReadUvarint(r)
			if err != nil || n > maxHintSize || n > uint64(r.Len()) {
				return fail("malformed host hint")
			}
			h := make([]byte, n)
			_, _ = io.ReadFull(r, h)
			if !utf8.Valid(h) {
				return fail("host hint is not UTF-8")
			}
			if i == 0 {
				out[len(out)-1].Via = string(h)
				continue
			}
			out[len(out)-1].Hosts = append(out[len(out)-1].Hosts, string(h))
		}
	}
	return out, nil
}

// sessionValues registers the body's values for the caller's session.
func (s *Server) sessionValues(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourceSession {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "only a session registers project values"))
		return
	}
	if !id.SessionRoot {
		// Only the scrim run that minted the session registers its project
		// values, never the agent or anything it starts: registered values
		// may take a catalog credential's binding, so a caller that could
		// register guesses would learn which guess is a credential (and
		// could empty the session's set mid-session).
		s.audit(r.Context(), agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source),
			SessionID: id.SessionID, UID: id.Peer.UID, PID: id.Peer.PID, Tool: ToolSessionValues,
			Outcome: agenttools.OutcomeRefused, Detail: "not the session's scrim run process"})
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only the scrim run process that started the session registers its project values"))
		return
	}
	if s.SessionValues == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "this scrim process does not take session values"))
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && ct != "application/octet-stream" && ct != ValuesContentType {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the values must be sent as %s", ValuesContentType))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxSessionValuesSize+1))
	if err != nil || len(body) > MaxSessionValuesSize {
		secret.WipeBytes(body)
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the values are larger than %d bytes", MaxSessionValuesSize))
		return
	}
	values, err := decodeValues(body, ct == ValuesContentType)
	secret.WipeBytes(body)
	if err != nil {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "%s", err.Error()))
		return
	}
	entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source), SessionID: id.SessionID,
		UID: id.Peer.UID, PID: id.Peer.PID, Tool: ToolSessionValues, Outcome: agenttools.OutcomeOK,
		Detail: strconv.Itoa(len(values)) + " project values registered for redaction"}
	n := len(values)
	registered, err := s.SessionValues(r.Context(), id.SessionID, values)
	if err != nil {
		s.logger().Warn("registering project values failed", "session", id.SessionID, "error", err)
		entry.Outcome, entry.Detail = agenttools.OutcomeError, "registering project values failed"
		s.audit(r.Context(), entry)
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the values could not be added to the redaction set"))
		return
	}
	s.audit(r.Context(), entry)
	writeJSON(w, http.StatusOK, SessionValuesOutput{Registered: n, Values: registered})
}

// SessionValuesOutput is the answer of PUT /v1/sessions/self/values.
type SessionValuesOutput struct {
	Registered int `json:"registered"`
	// Values are the registered values in request order: placeholders and
	// bindings, never a value. An older daemon sends none.
	Values []RegisteredValue `json:"values,omitempty"`
}

// RegisterValues adds values found in the session's project files to the
// redaction set for this session, replacing what it registered before. It
// returns once the data plane redacts them. The values are not wiped: the
// caller owns them.
func (c *Client) RegisterValues(ctx context.Context, values []NamedValue) (SessionValuesOutput, error) {
	body, err := EncodeValues(values)
	if err != nil {
		return SessionValuesOutput{}, agenttools.Errorf(agenttools.CodeInternal, "a value was wiped before it was sent")
	}
	defer secret.WipeBytes(body)
	var out SessionValuesOutput
	return out, c.do(ctx, http.MethodPut, "/sessions/self/values", nil, bytes.NewReader(body), ValuesContentType, &out)
}
