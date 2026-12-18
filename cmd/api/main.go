package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	defaultRegion      = "us-east-1"
	defaultPort        = "8080"
	presignTTL         = 5 * time.Minute
	maxUploadSizeBytes = 25 << 20 // 25 MB
)

// AppConfig contiene la configuración cargada desde .env y variables de entorno.
type AppConfig struct {
	InternalEndpoint string
	PublicEndpoint   string
	Bucket           string
	Prefix           string
	Region           string
	AccessKey        string
	SecretKey        string
	InsecureTLS      bool
	Port             string
}

// Server agrupa las dependencias de la API HTTP.
type Server struct {
	cfg           AppConfig
	s3Client      *s3.Client
	presignClient *s3.PresignClient
}

func main() {
	// Carga .env si existe en el directorio actual, sin sobrescribir variables ya definidas.
	if err := loadDotEnv(".env"); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("Error leyendo .env: %v", err)
	}

	cfg, err := loadAppConfig()
	if err != nil {
		log.Fatalf("Error de configuración: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	internalClient, err := newS3Client(ctx, cfg, cfg.InternalEndpoint)
	if err != nil {
		log.Fatalf("No se pudo crear cliente S3 interno: %v", err)
	}

	// El cliente de firma DEBE usar el endpoint público (el de Nginx Proxy Manager)
	// porque el header Host forma parte de la firma criptográfica SigV4.
	publicClient, err := newS3Client(ctx, cfg, cfg.PublicEndpoint)
	if err != nil {
		log.Fatalf("No se pudo crear cliente S3 público para presign: %v", err)
	}

	srv := &Server{
		cfg:           cfg,
		s3Client:      internalClient,
		presignClient: s3.NewPresignClient(publicClient),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", srv.handleHome)
	mux.HandleFunc("GET /api/files", srv.handleListFiles)
	mux.HandleFunc("POST /api/files", srv.handleUploadFile)
	mux.HandleFunc("GET /api/files/presign", srv.handlePresignGet)

	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           withCORS(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	log.Printf("API iniciada en http://localhost:%s", cfg.Port)
	log.Printf("  Bucket: %s | Prefijo: %s", cfg.Bucket, cfg.Prefix)
	log.Printf("  S3 Interno (API -> QuObjects): %s", cfg.InternalEndpoint)
	log.Printf("  S3 Público (Presigned URL -> NPM): %s", cfg.PublicEndpoint)

	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("Error del servidor HTTP: %v", err)
	}
}

// handleListFiles lista los objetos dentro del bucket y prefijo configurados.
func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	listPrefix := s.cfg.Prefix
	if listPrefix != "" && !strings.HasSuffix(listPrefix, "/") {
		listPrefix += "/"
	}

	out, err := s.s3Client.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.cfg.Bucket),
		Prefix:  aws.String(listPrefix),
		MaxKeys: aws.Int32(50),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("error listando objetos en S3: %v", err))
		return
	}

	type fileItem struct {
		Key          string    `json:"key"`
		Size         int64     `json:"size"`
		LastModified time.Time `json:"lastModified"`
	}

	items := make([]fileItem, 0, len(out.Contents))
	for _, obj := range out.Contents {
		items = append(items, fileItem{
			Key:          aws.ToString(obj.Key),
			Size:         aws.ToInt64(obj.Size),
			LastModified: aws.ToTime(obj.LastModified),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"bucket": s.cfg.Bucket,
		"prefix": s.cfg.Prefix,
		"files":  items,
	})
}

// handleUploadFile recibe un archivo vía multipart/form-data y lo guarda en QuObjects.
func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSizeBytes)
	if err := r.ParseMultipartForm(maxUploadSizeBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "archivo demasiado grande o multipart inválido")
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "falta el campo 'file' en el formulario")
		return
	}
	defer file.Close()

	// Sanitiza el nombre para evitar rutas maliciosas (../).
	safeName := path.Base(strings.ReplaceAll(header.Filename, "\\", "/"))
	if safeName == "." || safeName == "/" || safeName == "" {
		writeJSONError(w, http.StatusBadRequest, "nombre de archivo inválido")
		return
	}

	key := safeName
	if s.cfg.Prefix != "" {
		key = s.cfg.Prefix + "/" + safeName
	}

	contentType := header.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	_, err = s.s3Client.PutObject(r.Context(), &s3.PutObjectInput{
		Bucket:      aws.String(s.cfg.Bucket),
		Key:         aws.String(key),
		Body:        file,
		ContentType: aws.String(contentType),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("error subiendo a S3: %v", err))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"key":         key,
		"contentType": contentType,
		"size":        header.Size,
	})
}

// handlePresignGet genera una URL prefirmada temporal apuntando al endpoint público (NPM).
// En una app real, aquí validarías el JWT del usuario y si tiene permiso sobre esa key.
func (s *Server) handlePresignGet(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "el parámetro 'key' es obligatorio")
		return
	}

	// Evita acceso fuera del prefijo permitido.
	if s.cfg.Prefix != "" && !strings.HasPrefix(key, s.cfg.Prefix+"/") {
		writeJSONError(w, http.StatusForbidden, "no tienes permiso para acceder a esta ruta")
		return
	}

	req, err := s.presignClient.PresignGetObject(r.Context(), &s3.GetObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(presignTTL))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("no se pudo firmar la URL: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"key":       key,
		"url":       req.URL,
		"expiresIn": int(presignTTL.Seconds()),
	})
}

// handleHome sirve una interfaz mínima HTML para probar subida y URLs prefirmadas contra NPM.
func (s *Server) handleHome(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(demoHTML))
}

func newS3Client(ctx context.Context, cfg AppConfig, endpoint string) (*s3.Client, error) {
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec // Entorno local con cert autofirmado
			},
		},
	}

	awsCfg, err := config.LoadDefaultConfig(
		ctx,
		config.WithRegion(cfg.Region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, "")),
		config.WithHTTPClient(httpClient),
	)
	if err != nil {
		return nil, err
	}

	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	}), nil
}

func loadAppConfig() (AppConfig, error) {
	internalEndpoint := strings.TrimRight(os.Getenv("QUOBJECTS_ENDPOINT"), "/")
	publicEndpoint := strings.TrimRight(os.Getenv("QUOBJECTS_PUBLIC_ENDPOINT"), "/")
	if publicEndpoint == "" {
		publicEndpoint = internalEndpoint
	}

	accessKey := os.Getenv("QUOBJECTS_ACCESS_KEY")
	secretKey := os.Getenv("QUOBJECTS_SECRET_KEY")
	bucket := os.Getenv("QUOBJECTS_BUCKET")

	if internalEndpoint == "" || accessKey == "" || secretKey == "" || bucket == "" {
		return AppConfig{}, errors.New("faltan variables requeridas en .env (QUOBJECTS_ENDPOINT, QUOBJECTS_ACCESS_KEY, QUOBJECTS_SECRET_KEY, QUOBJECTS_BUCKET)")
	}

	region := os.Getenv("QUOBJECTS_REGION")
	if region == "" {
		region = defaultRegion
	}

	port := os.Getenv("API_PORT")
	if port == "" {
		port = defaultPort
	}

	insecure := strings.EqualFold(os.Getenv("QUOBJECTS_INSECURE_TLS"), "true")

	return AppConfig{
		InternalEndpoint: internalEndpoint,
		PublicEndpoint:   publicEndpoint,
		Bucket:           bucket,
		Prefix:           strings.Trim(os.Getenv("QUOBJECTS_PREFIX"), "/"),
		Region:           region,
		AccessKey:        accessKey,
		SecretKey:        secretKey,
		InsecureTLS:      insecure,
		Port:             port,
	}, nil
}

func loadDotEnv(filename string) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	return scanner.Err()
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

const demoHTML = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <title>Prueba QuObjects + NPM (Presigned URLs)</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; }
    .card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
    button { padding: .45rem .8rem; cursor: pointer; }
    li { margin: .5rem 0; display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
    img, iframe { max-width: 100%; margin-top: 1rem; border: 1px solid #ccc; }
    code { background: #f4f4f4; padding: .15rem .3rem; border-radius: 4px; word-break: break-all; }
  </style>
</head>
<body>
  <h2>Prueba de URLs Prefirmadas (QuObjects + NPM)</h2>
  <div class="card">
    <form id="uploadForm">
      <input type="file" id="fileInput" required />
      <button type="submit">Subir vía API</button>
    </form>
  </div>
  <div class="card">
    <button onclick="loadFiles()">Refrescar lista</button>
    <ul id="fileList"></ul>
  </div>
  <div class="card" id="previewCard" style="display:none;">
    <div><strong>URL Prefirmada generada:</strong><br><code id="presignedUrl"></code></div>
    <div id="preview"></div>
  </div>

  <script>
    async function loadFiles() {
      const res = await fetch('/api/files');
      const data = await res.json();
      const ul = document.getElementById('fileList');
      ul.innerHTML = '';
      (data.files || []).forEach(f => {
        const li = document.createElement('li');
        li.innerHTML = '<span>' + f.key + ' (' + f.size + ' bytes)</span>';
        const btn = document.createElement('button');
        btn.textContent = 'Ver con URL prefirmada';
        btn.onclick = () => openPresigned(f.key);
        li.appendChild(btn);
        ul.appendChild(li);
      });
    }

    async function openPresigned(key) {
      const res = await fetch('/api/files/presign?key=' + encodeURIComponent(key));
      const data = await res.json();
      if (!res.ok) { alert(data.error || 'Error'); return; }
      document.getElementById('previewCard').style.display = 'block';
      document.getElementById('presignedUrl').textContent = data.url;
      const preview = document.getElementById('preview');
      if (/\.(png|jpe?g|gif|webp)$/i.test(key)) {
        preview.innerHTML = '<img src="' + data.url + '" alt="preview" />';
      } else if (/\.pdf$/i.test(key)) {
        preview.innerHTML = '<iframe src="' + data.url + '" width="100%" height="500"></iframe>';
      } else {
        preview.innerHTML = '<p><a href="' + data.url + '" target="_blank">Descargar / Abrir archivo</a></p>';
      }
    }

    document.getElementById('uploadForm').onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData();
      fd.append('file', document.getElementById('fileInput').files[0]);
      const res = await fetch('/api/files', { method: 'POST', body: fd });
      if (res.ok) { await loadFiles(); } else { alert('Error subiendo archivo'); }
    };

    loadFiles();
  </script>
</body>
</html>`
