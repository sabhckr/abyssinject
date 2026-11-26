package normalize

import "abyssinject.local/ingest/internal/structure"

// Output structs mirror abyssinject.contracts.http field for field. Every
// field is always emitted (null for absent values) like Pydantic's dump.

type Header struct {
	Name         string  `json:"name"`
	ValueDisplay string  `json:"value_display"`
	Redacted     bool    `json:"redacted"`
	Fingerprint  *string `json:"fingerprint"`
}

type Parameter struct {
	Name          string   `json:"name"`
	Location      string   `json:"location"`
	Position      int      `json:"position"`
	Occurrence    int      `json:"occurrence"`
	JSONPath      *string  `json:"json_path"`
	ValueDisplay  string   `json:"value_display"`
	ValueCategory string   `json:"value_category"`
	ValueLength   int      `json:"value_length"`
	Encoding      string   `json:"encoding"`
	Traits        []string `json:"traits"`
	Redacted      bool     `json:"redacted"`
	Fingerprint   *string  `json:"fingerprint"`
}

type ServerTiming struct {
	Name        string   `json:"name"`
	DurationMs  *float64 `json:"duration_ms"`
	Description *string  `json:"description"`
}

type Timing struct {
	TotalMs      *float64       `json:"total_ms"`
	BlockedMs    *float64       `json:"blocked_ms"`
	DNSMs        *float64       `json:"dns_ms"`
	ConnectMs    *float64       `json:"connect_ms"`
	SSLMs        *float64       `json:"ssl_ms"`
	SendMs       *float64       `json:"send_ms"`
	WaitMs       *float64       `json:"wait_ms"`
	ReceiveMs    *float64       `json:"receive_ms"`
	ServerTiming []ServerTiming `json:"server_timing"`
}

type Request struct {
	Method      string      `json:"method"`
	Scheme      string      `json:"scheme"`
	Host        string      `json:"host"`
	Port        int         `json:"port"`
	Path        string      `json:"path"`
	HTTPVersion *string     `json:"http_version"`
	Headers     []Header    `json:"headers"`
	Parameters  []Parameter `json:"parameters"`
	ContentType *string     `json:"content_type"`
	BodySize    int64       `json:"body_size"`
	BodySHA256  *string     `json:"body_sha256"`
}

type Response struct {
	Status          int                  `json:"status"`
	StatusText      *string              `json:"status_text"`
	HTTPVersion     *string              `json:"http_version"`
	Headers         []Header             `json:"headers"`
	ContentType     *string              `json:"content_type"`
	BodySize        int64                `json:"body_size"`
	BodySHA256      *string              `json:"body_sha256"`
	BodyAvailable   bool                 `json:"body_available"`
	Structure       *structure.Structure `json:"structure"`
	ErrorSignatures []structure.Match    `json:"error_signatures"`
}

type Redaction struct {
	Applied bool           `json:"applied"`
	Counts  map[string]int `json:"counts"`
}

type Message struct {
	Contract           string    `json:"contract"`
	MessageID          string    `json:"message_id"`
	ArtifactID         string    `json:"artifact_id"`
	SourceFormat       string    `json:"source_format"`
	SourceIndex        int       `json:"source_index"`
	StartedAt          *string   `json:"started_at"`
	ConnectionID       *string   `json:"connection_id"`
	ServerAddress      *string   `json:"server_address"`
	SessionFingerprint *string   `json:"session_fingerprint"`
	Request            Request   `json:"request"`
	Response           *Response `json:"response"`
	Timing             Timing    `json:"timing"`
	Redaction          Redaction `json:"redaction"`
	Warnings           []string  `json:"warnings"`
}

type Pair struct{ Name, Value string }

// RawResponse / RawExchange mirror the Python dataclasses (in memory only).
type RawResponse struct {
	Status       int
	StatusText   *string
	HTTPVersion  *string
	Headers      []Pair
	Body         []byte
	HasBody      bool
	DeclaredSize *int64
	MimeType     *string
}

type RawExchange struct {
	SourceIndex      int
	Method           string
	URL              string
	HTTPVersion      *string
	Headers          []Pair
	Body             []byte
	HasBody          bool
	DeclaredBodySize *int64
	MimeType         *string
	PostParams       []Pair
	Response         *RawResponse
	StartedAt        *string
	TotalMs          *float64
	Timings          map[string]*float64
	ConnectionID     *string
	ServerAddress    *string
	Warnings         []string
}

// Skip signals that an entry cannot be normalized (reason is reported).
type Skip struct{ Reason string }

func (s *Skip) Error() string { return s.Reason }
