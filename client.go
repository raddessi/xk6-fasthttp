package fasthttp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	e "github.com/domsolutions/xk6-fasthttp/errors"
	"github.com/domsolutions/xk6-fasthttp/metrics"
	"github.com/domsolutions/xk6-fasthttp/tracer"
	"github.com/grafana/sobek"
	http "github.com/valyala/fasthttp"
	proxy "github.com/valyala/fasthttp/fasthttpproxy"
	"go.k6.io/k6/js/common"
	"go.k6.io/k6/js/modules"
	"go.k6.io/k6/lib/netext/httpext"
)

const (
	defaultDialTimeout     = 5 * time.Second
	defaultMaxConnsPerHost = 1
)

type ClientConfig struct {
	DialTimeout     int
	Proxy           string
	MaxConnDuration int
	UserAgent       string
	ReadBufferSize  int
	WriteBufferSize int
	ReadTimeout     int
	WriteTimeout    int
	MaxConnsPerHost int
	TLSConfig       TLSConfig
}

type TLSConfig struct {
	InsecureSkipVerify bool
	PrivateKey         string
	Certificate        string
}

type Client struct {
	fhc              *http.Client
	vu               modules.VU
	metrics          *metrics.MetricDispatcher
	metricsSetupOnce *sync.Once
	dialSetupOnce    *sync.Once
	config           ClientConfig
	lastIteration    int64
}


func (mi *ModuleInstance) Client(call sobek.ConstructorCall, rt *sobek.Runtime) *sobek.Object {
	if mi.vu.State() != nil {
		common.Throw(rt, errors.New("creating client objects is allowed only in the Init context"))
	}

	var config ClientConfig
	err := rt.ExportTo(call.Argument(0), &config)
	if err != nil {
		common.Throw(rt, fmt.Errorf("client constructor expects first argument to be ClientConfig got error %v", err))
	}

	fhc, err := parseClientConfig(config)
	if err != nil {
		common.Throw(rt, err)
	}

	c := &Client{
		fhc:              fhc,
		vu:               mi.vu,
		metricsSetupOnce: &sync.Once{},
		dialSetupOnce:    &sync.Once{},
		config:           config,
	}
	return rt.ToValue(c).ToObject(rt)
}

// parseClientConfig builds the fasthttp.Client with everything except the
// Dial function, which is wired up lazily on first request once vu.State()
// is available (so we can read VUIDGlobal and Options.LocalIPs).
func parseClientConfig(config ClientConfig) (*http.Client, error) {
	if config.TLSConfig.PrivateKey != "" && config.TLSConfig.Certificate == "" {
		return nil, errors.New("blank certificate")
	}
	if config.TLSConfig.PrivateKey == "" && config.TLSConfig.Certificate != "" {
		return nil, errors.New("blank private key")
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: config.TLSConfig.InsecureSkipVerify,
	}

	if config.TLSConfig.Certificate != "" && config.TLSConfig.PrivateKey != "" {
		cert, err := tls.LoadX509KeyPair(config.TLSConfig.Certificate, config.TLSConfig.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to load key/cert; %v", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	maxConnsPerHost := defaultMaxConnsPerHost
	if config.MaxConnsPerHost > 0 {
		maxConnsPerHost = config.MaxConnsPerHost
	}

	fhc := &http.Client{
		Name:                          config.UserAgent,
		MaxConnDuration:               time.Duration(config.MaxConnDuration) * time.Second,
		ReadBufferSize:                config.ReadBufferSize,
		WriteBufferSize:               config.WriteBufferSize,
		WriteTimeout:                  time.Duration(config.WriteTimeout) * time.Second,
		ReadTimeout:                   time.Duration(config.ReadTimeout) * time.Second,
		MaxConnsPerHost:               maxConnsPerHost,
		DisableHeaderNamesNormalizing: true,
		TLSConfig:                     tlsConfig,
	}

	return fhc, nil
}

// setupDial resolves the per-VU local source IP (if --local-ips / K6_LOCAL_IPS
// was set) and installs the appropriate Dial function on the fasthttp.Client.
// Must be called with state available (i.e. not from Init context).
func (c *Client) setupDial() {
	c.dialSetupOnce.Do(func() {
		state := c.vu.State()

		timeout := defaultDialTimeout
		if c.config.DialTimeout > 0 {
			timeout = time.Duration(c.config.DialTimeout) * time.Second
		}

		var localAddr *net.TCPAddr
		if state != nil && state.Options.LocalIPs.Valid {
			// Mirror k6 core: VUIDGlobal is 1-indexed, pool is 0-indexed,
			// Pool.GetIP handles modulo wrap.
			idx := state.VUIDGlobal - 1
			ip := state.Options.LocalIPs.Pool.GetIP(idx)
			if ip != nil {
				localAddr = &net.TCPAddr{IP: ip}
			}
		}

		// If no LocalAddr is needed, preserve original behavior exactly
		// (use stdlib fasthttp.DialTimeout / fasthttpproxy helpers).
		if localAddr == nil {
			c.fhc.Dial = func(addr string) (net.Conn, error) {
				if c.config.Proxy != "" {
					return proxy.FasthttpHTTPDialerTimeout(c.config.Proxy, timeout)(addr)
				}
				return http.DialTimeout(addr, timeout)
			}
			return
		}

		// LocalAddr is set: use a TCPDialer bound to that source IP.
		tcpDialer := &http.TCPDialer{
			Concurrency: 1000,
			LocalAddr:   localAddr,
		}

		if c.config.Proxy != "" {
			c.fhc.Dial = httpProxyDialer(c.config.Proxy, timeout, tcpDialer)
			return
		}

		c.fhc.Dial = func(addr string) (net.Conn, error) {
			return tcpDialer.DialTimeout(addr, timeout)
		}
	})
}

// httpProxyDialer is a minimal re-implementation of
// fasthttpproxy.FasthttpHTTPDialerTimeout that routes the TCP connection to
// the proxy through the supplied TCPDialer so LocalAddr is honored.
func httpProxyDialer(proxyAddr string, timeout time.Duration, dialer *http.TCPDialer) http.DialFunc {
	var authHeader string
	if strings.Contains(proxyAddr, "@") {
		parts := strings.SplitN(proxyAddr, "@", 2)
		authHeader = "Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(parts[0])) + "\r\n"
		proxyAddr = parts[1]
	}

	return func(addr string) (net.Conn, error) {
		conn, err := dialer.DialTimeout(proxyAddr, timeout)
		if err != nil {
			return nil, err
		}

		req := "CONNECT " + addr + " HTTP/1.1\r\n" +
			"Host: " + addr + "\r\n" +
			authHeader +
			"\r\n"

		if _, err := conn.Write([]byte(req)); err != nil {
			conn.Close()
			return nil, err
		}

		res := http.AcquireResponse()
		defer http.ReleaseResponse(res)
		res.SkipBody = true

		if err := res.Read(bufio.NewReader(conn)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("reading proxy CONNECT response: %w", err)
		}
		if res.Header.StatusCode() != 200 {
			conn.Close()
			return nil, fmt.Errorf("proxy CONNECT to %s failed: status %d",
				addr, res.Header.StatusCode())
		}
		return conn, nil
	}
}

func (c *Client) verifyReq(r *sobek.Object) {
	if _, ok := r.Export().(*RequestWrapper); !ok {
		common.Throw(c.vu.Runtime(), errors.New("object not a Request"))
	}
}

func (c *Client) Options(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodOptions)
}

func (c *Client) Put(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodPut)
}

func (c *Client) Patch(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodPatch)
}

func (c *Client) Delete(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodDelete)
}

func (c *Client) Post(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodPost)
}

func (c *Client) Get(r *sobek.Object) (*Response, error) {
	c.verifyReq(r)
	return c.makeReq(r.Export().(*RequestWrapper), http.MethodGet)
}

func setBody(method string, body interface{}) bool {
	return body != nil && method != http.MethodHead && method != http.MethodGet
}

func (c *Client) setupCachedReq(reqw *RequestWrapper, method string) error {
	if setBody(method, reqw.Body) {
		switch reqw.Body.(type) {
		case *FileStream:
			f := reqw.Body.(*FileStream)
			if _, err := f.Seek(0, 0); err != nil {
				c.vu.State().Logger.WithError(err).Error("Failed to reset stream to beginning")
				return err
			}
			reqw.req.SetBodyStream(f, -1)
		}
		return nil
	}

	reqw.req.SetBody(nil)
	reqw.req.SetBodyStream(nil, 0)
	reqw.req.Header.SetMethod(method)
	return nil
}

func (c *Client) setupNewReq(reqw *RequestWrapper, method string) error {
	reqw.req.SetRequestURI(reqw.Url)

	if reqw.Host != "" {
		reqw.req.UseHostHeader = true
		reqw.req.Header.SetHost(reqw.Host)
	}

	if setBody(method, reqw.Body) {
		switch reqw.Body.(type) {
		case string:
			reqw.req.SetBody([]byte(reqw.Body.(string)))
		case sobek.ArrayBuffer:
			reqw.req.SetBody(reqw.Body.(sobek.ArrayBuffer).Bytes())
		case *FileStream:
			f := reqw.Body.(*FileStream)
			if _, err := f.Seek(0, 0); err != nil {
				c.vu.State().Logger.WithError(err).Error("Failed to reset stream to beginning")
				return err
			}
			reqw.req.SetBodyStream(f, -1)
		default:
			return errors.New("req body type not supported")
		}
	}

	if reqw.DisableKeepAlive {
		reqw.req.Header.SetConnectionClose()
	}
	for field, val := range reqw.Headers {
		reqw.req.Header.Set(field, val)
	}

	reqw.req.Header.SetMethod(method)
	return nil
}

func (c *Client) applyConnectionReuseOptions() {
	state := c.vu.State()
	if state == nil {
		return
	}

	if state.Options.NoVUConnectionReuse.Bool {
		iter := state.Iteration
		if iter != c.lastIteration {
			c.fhc.CloseIdleConnections()
			c.lastIteration = iter
		}
	}
}

func (c *Client) makeReq(req *RequestWrapper, method string) (*Response, error) {
	// Lazily install the dial function now that vu.State() is available.
	c.setupDial()

	if r := req.reqPool.Get(); r != nil {
		req.req = r.(*http.Request)
		if err := c.setupCachedReq(req, method); err != nil {
			return nil, err
		}
	} else {
		req.req = http.AcquireRequest()
		if err := c.setupNewReq(req, method); err != nil {
			return nil, err
		}
	}

	defer func() {
		req.reqPool.Put(req.req)
		req.req = nil
	}()

	c.metricsSetupOnce.Do(func() {
		tags := c.vu.State().Tags.GetCurrentValues()
		c.metrics = metrics.NewMetricDispatcher(&tags, c.vu.State())
	})

	c.applyConnectionReuseOptions()

	var resp *Response
	var err error
	if resp, err = c.do(c.vu.Context(), req); err != nil {
		return nil, err
	}

	return resp, nil
}

func (c *Client) do(ctx context.Context, req *RequestWrapper) (response *Response, err error) {
	resp := http.AcquireResponse()

	defer func() {
		http.ReleaseResponse(resp)
		if !req.Throw {
			err = nil
		}
	}()

	c.metrics.ProcessLastSavedRequest(c.vu.Context(), nil)

	t1 := time.Now()
	err = c.fhc.Do(req.req, resp)
	trial := &tracer.Trail{Duration: time.Since(t1)}

	c.metrics.SaveCurrentRequest(c.vu.Context(), &metrics.UnfinishedRequest{
		Ctx:      ctx,
		Trail:    trial,
		Request:  req.req,
		Response: resp,
		Err:      err,
	})

	if err != nil {
		if !req.Throw {
			c.vu.State().Logger.WithError(err).Warn("Request Failed")
		}
		return nil, err
	}

	r := &httpext.Response{}
	r.Status = resp.StatusCode()
	r.RemoteIP = resp.RemoteAddr().String()
	r.URL = req.req.URI().String()

	r.Headers = make(map[string]string)
	resp.Header.VisitAll(func(key, value []byte) {
		r.Headers[string(key)] = string(value)
	})

	response = &Response{Response: r, client: c}

	response.Body, err = readResponseBody(req.responseType, resp)
	if err != nil {
		var code e.ErrCode
		code, response.Error = e.ErrorCodeForError(err)
		response.ErrorCode = int(code)
		return response, err
	}

	return response, nil
}

