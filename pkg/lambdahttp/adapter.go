package lambdahttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/aws/aws-lambda-go/events"
)

// HandlerFunc is the AWS Lambda handler signature for API Gateway HTTP API (Payload Format 2.0).
type HandlerFunc func(ctx context.Context, req events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error)

// NewHandler adapts a standard net/http.Handler (such as api.Server or authpole.Provider.Handler())
// to an AWS Lambda API Gateway HTTP API v2 handler.
func NewHandler(h http.Handler) HandlerFunc {
	return func(ctx context.Context, req events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
		httpReq, err := toHTTPRequest(ctx, req)
		if err != nil {
			return events.APIGatewayV2HTTPResponse{
				StatusCode: http.StatusBadRequest,
				Headers:    map[string]string{"Content-Type": "application/json"},
				Body:       `{"error":"invalid_request","message":"malformed HTTP request"}`,
			}, nil
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httpReq)
		return toAPIGatewayV2Response(rec), nil
	}
}

func toHTTPRequest(ctx context.Context, req events.APIGatewayV2HTTPRequest) (*http.Request, error) {
	method := req.RequestContext.HTTP.Method
	if method == "" {
		method = http.MethodGet
	}

	rawPath := req.RawPath
	if rawPath == "" {
		rawPath = req.RequestContext.HTTP.Path
	}
	if rawPath == "" {
		rawPath = "/"
	}
	if stage := req.RequestContext.Stage; stage != "" && stage != "$default" && strings.HasSuffix(req.RequestContext.DomainName, ".amazonaws.com") {
		prefix := "/" + stage
		if rawPath == prefix {
			rawPath = "/"
		} else if strings.HasPrefix(rawPath, prefix+"/") {
			rawPath = strings.TrimPrefix(rawPath, prefix)
		}
	}

	rawQuery := req.RawQueryString
	if rawQuery == "" && len(req.QueryStringParameters) > 0 {
		q := url.Values{}
		for k, v := range req.QueryStringParameters {
			q.Set(k, v)
		}
		rawQuery = q.Encode()
	}

	var bodyBytes []byte
	if req.Body != "" {
		if req.IsBase64Encoded {
			decoded, err := base64.StdEncoding.DecodeString(req.Body)
			if err != nil {
				return nil, fmt.Errorf("decode base64 request body: %w", err)
			}
			bodyBytes = decoded
		} else {
			bodyBytes = []byte(req.Body)
		}
	}

	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	} else {
		bodyReader = http.NoBody
	}

	requestURI := rawPath
	if rawQuery != "" {
		requestURI += "?" + rawQuery
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, requestURI, bodyReader)
	if err != nil {
		return nil, err
	}

	httpReq.ContentLength = int64(len(bodyBytes))
	httpReq.RequestURI = requestURI
	if req.RequestContext.HTTP.SourceIP != "" {
		httpReq.RemoteAddr = req.RequestContext.HTTP.SourceIP
	}

	for k, v := range req.Headers {
		httpReq.Header.Add(k, v)
	}

	if len(req.Cookies) > 0 {
		cookieHeader := strings.Join(req.Cookies, "; ")
		if existing := httpReq.Header.Get("Cookie"); existing != "" {
			httpReq.Header.Set("Cookie", existing+"; "+cookieHeader)
		} else {
			httpReq.Header.Set("Cookie", cookieHeader)
		}
	}

	host := httpReq.Header.Get("Host")
	if host == "" {
		host = req.RequestContext.DomainName
	}
	if host != "" {
		httpReq.Host = host
		httpReq.URL.Host = host
	}

	proto := httpReq.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		proto = "https"
		httpReq.Header.Set("X-Forwarded-Proto", proto)
	}
	httpReq.URL.Scheme = proto

	return httpReq, nil
}

func toAPIGatewayV2Response(rec *httptest.ResponseRecorder) events.APIGatewayV2HTTPResponse {
	res := rec.Result()
	defer res.Body.Close()

	headers := make(map[string]string, len(res.Header))
	var cookies []string
	for k, vals := range res.Header {
		if len(vals) == 0 {
			continue
		}
		if strings.EqualFold(k, "Set-Cookie") {
			cookies = append(cookies, vals...)
			continue
		}
		headers[k] = strings.Join(vals, ", ")
	}

	bodyBytes := rec.Body.Bytes()
	isBinary := isBinaryResponse(res.Header, bodyBytes)
	var body string
	if isBinary {
		body = base64.StdEncoding.EncodeToString(bodyBytes)
	} else {
		body = string(bodyBytes)
	}

	return events.APIGatewayV2HTTPResponse{
		StatusCode:      res.StatusCode,
		Headers:         headers,
		Cookies:         cookies,
		Body:            body,
		IsBase64Encoded: isBinary,
	}
}

func isBinaryResponse(headers http.Header, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	if ce := strings.TrimSpace(headers.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return true
	}
	ct := strings.ToLower(headers.Get("Content-Type"))
	switch {
	case strings.HasPrefix(ct, "text/"),
		strings.Contains(ct, "json"),
		strings.Contains(ct, "xml"),
		strings.Contains(ct, "javascript"),
		strings.Contains(ct, "x-www-form-urlencoded"):
		return false
	case ct != "":
		return !utf8.Valid(body) ||
			strings.HasPrefix(ct, "image/") ||
			strings.HasPrefix(ct, "audio/") ||
			strings.HasPrefix(ct, "video/") ||
			strings.HasPrefix(ct, "font/") ||
			strings.HasPrefix(ct, "application/octet-stream") ||
			strings.HasPrefix(ct, "application/pdf") ||
			strings.HasPrefix(ct, "application/zip")
	default:
		return !utf8.Valid(body)
	}
}
