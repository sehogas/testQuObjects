package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	defaultEndpoint = "https://tu-servidor-qnap:8010"
	defaultBucket   = "mi-bucket"
	defaultPrefix   = "mi-prefijo"
	defaultRegion   = "us-east-1"
	requestTimeout  = 30 * time.Second
)

// AppConfig centraliza la configuración de conexión hacia QuObjects (S3 compatible).
type AppConfig struct {
	Endpoint    string
	Bucket      string
	Prefix      string
	Region      string
	AccessKey   string
	SecretKey   string
	InsecureTLS bool
	Cleanup     bool
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Error de configuración: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	client, err := newS3Client(ctx, cfg)
	if err != nil {
		log.Fatalf("No se pudo inicializar el cliente S3: %v", err)
	}

	if err := runSmokeTest(ctx, client, cfg); err != nil {
		log.Fatalf("La prueba contra QuObjects falló: %v", err)
	}

	log.Println("Todas las pruebas contra QuObjects finalizaron correctamente.")
}

// loadConfig carga la configuración combinando variables de entorno y flags CLI.
// Las credenciales se leen únicamente desde variables de entorno para evitar
// exponer secretos en el código fuente o en el historial de comandos.
func loadConfig() (AppConfig, error) {
	endpoint := flag.String("endpoint", envOrDefault("QUOBJECTS_ENDPOINT", defaultEndpoint), "URL del endpoint S3 de QuObjects")
	bucket := flag.String("bucket", envOrDefault("QUOBJECTS_BUCKET", defaultBucket), "Nombre del bucket destino")
	prefix := flag.String("prefix", envOrDefault("QUOBJECTS_PREFIX", defaultPrefix), "Carpeta/prefijo dentro del bucket")
	region := flag.String("region", envOrDefault("QUOBJECTS_REGION", defaultRegion), "Región S3 (por defecto us-east-1)")
	insecure := flag.Bool("insecure", envBoolOrDefault("QUOBJECTS_INSECURE_TLS", true), "Omitir verificación de certificado TLS (solo entornos locales/autofirmados)")
	cleanup := flag.Bool("cleanup", envBoolOrDefault("QUOBJECTS_CLEANUP", true), "Eliminar el objeto de prueba al finalizar")
	flag.Parse()

	accessKey := firstNonEmpty(os.Getenv("QUOBJECTS_ACCESS_KEY"), os.Getenv("AWS_ACCESS_KEY_ID"))
	secretKey := firstNonEmpty(os.Getenv("QUOBJECTS_SECRET_KEY"), os.Getenv("AWS_SECRET_ACCESS_KEY"))

	if accessKey == "" || secretKey == "" {
		return AppConfig{}, errors.New("faltan credenciales: define QUOBJECTS_ACCESS_KEY y QUOBJECTS_SECRET_KEY (o AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)")
	}

	return AppConfig{
		Endpoint:    strings.TrimRight(*endpoint, "/"),
		Bucket:      *bucket,
		Prefix:      strings.Trim(*prefix, "/"),
		Region:      *region,
		AccessKey:   accessKey,
		SecretKey:   secretKey,
		InsecureTLS: *insecure,
		Cleanup:     *cleanup,
	}, nil
}

// newS3Client construye un cliente S3 configurado para appliances on-premise como QNAP QuObjects.
func newS3Client(ctx context.Context, cfg AppConfig) (*s3.Client, error) {
	if cfg.InsecureTLS {
		log.Println("ADVERTENCIA: Verificación TLS deshabilitada (InsecureSkipVerify=true). Usar solo en red local con certificado autofirmado.")
	}

	httpClient := &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				// Necesario habitualmente al conectar por IP local (192.168.x.x) con certificado autofirmado.
				// En producción se recomienda cargar el certificado raíz (RootCAs) en lugar de omitir la verificación.
				InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec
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
		return nil, fmt.Errorf("error cargando configuración AWS SDK: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(cfg.Endpoint)
		// QuObjects expone buckets mediante path-style (https://host:puerto/bucket/clave)
		// en lugar de virtual-hosted-style (https://bucket.host:puerto/clave).
		o.UsePathStyle = true
		// Evita checksums en streaming que algunos servidores S3-compatibles antiguos rechazan.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})

	return client, nil
}

// runSmokeTest ejecuta un ciclo completo de verificación: acceso al bucket, subida, listado, descarga y limpieza.
func runSmokeTest(ctx context.Context, client *s3.Client, cfg AppConfig) error {
	log.Printf("Conectando a QuObjects en %s | Bucket: %s | Carpeta/Prefijo: %s", cfg.Endpoint, cfg.Bucket, cfg.Prefix)

	if err := verifyBucket(ctx, client, cfg.Bucket); err != nil {
		return err
	}

	objectKey := buildObjectKey(cfg.Prefix, fmt.Sprintf("prueba-quobjects-%d.txt", time.Now().Unix()))
	payload := fmt.Sprintf("Prueba de conectividad QuObjects desde Go - %s\n", time.Now().Format(time.RFC3339))

	if err := uploadObject(ctx, client, cfg.Bucket, objectKey, payload); err != nil {
		return err
	}

	if err := listObjects(ctx, client, cfg.Bucket, cfg.Prefix); err != nil {
		return err
	}

	if err := downloadAndVerify(ctx, client, cfg.Bucket, objectKey, payload); err != nil {
		return err
	}

	if cfg.Cleanup {
		if err := deleteObject(ctx, client, cfg.Bucket, objectKey); err != nil {
			return err
		}
	} else {
		log.Printf("Limpieza desactivada (-cleanup=false). Objeto conservado en: %s/%s", cfg.Bucket, objectKey)
	}

	return nil
}

func verifyBucket(ctx context.Context, client *s3.Client, bucket string) error {
	log.Printf("[1/5] Verificando acceso al bucket '%s'...", bucket)
	_, err := client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		return fmt.Errorf("no se pudo acceder al bucket '%s' (verifica nombre, permisos o endpoint): %w", bucket, err)
	}
	log.Printf("      Bucket '%s' accesible.", bucket)
	return nil
}

func uploadObject(ctx context.Context, client *s3.Client, bucket, key, content string) error {
	log.Printf("[2/5] Subiendo objeto de prueba '%s'...", key)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        strings.NewReader(content),
		ContentType: aws.String("text/plain; charset=utf-8"),
	})
	if err != nil {
		return fmt.Errorf("error al subir objeto '%s': %w", key, err)
	}
	log.Printf("      Objeto subido (%d bytes).", len(content))
	return nil
}

func listObjects(ctx context.Context, client *s3.Client, bucket, prefix string) error {
	listPrefix := prefix
	if listPrefix != "" && !strings.HasSuffix(listPrefix, "/") {
		listPrefix += "/"
	}

	log.Printf("[3/5] Listando objetos en '%s/%s'...", bucket, listPrefix)
	out, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(bucket),
		Prefix:  aws.String(listPrefix),
		MaxKeys: aws.Int32(20),
	})
	if err != nil {
		return fmt.Errorf("error al listar objetos con prefijo '%s': %w", listPrefix, err)
	}

	log.Printf("      Objetos encontrados: %d", len(out.Contents))
	for _, obj := range out.Contents {
		log.Printf("      - %s (%d bytes)", aws.ToString(obj.Key), aws.ToInt64(obj.Size))
	}
	return nil
}

func downloadAndVerify(ctx context.Context, client *s3.Client, bucket, key, expected string) error {
	log.Printf("[4/5] Descargando y verificando objeto '%s'...", key)
	out, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("error al descargar objeto '%s': %w", key, err)
	}
	defer out.Body.Close()

	data, err := io.ReadAll(out.Body)
	if err != nil {
		return fmt.Errorf("error leyendo cuerpo de '%s': %w", key, err)
	}

	if !bytes.Equal(data, []byte(expected)) {
		return fmt.Errorf("el contenido descargado no coincide con el enviado (esperado %d bytes, recibido %d bytes)", len(expected), len(data))
	}

	log.Printf("      Contenido verificado correctamente (%d bytes).", len(data))
	return nil
}

func deleteObject(ctx context.Context, client *s3.Client, bucket, key string) error {
	log.Printf("[5/5] Eliminando objeto de prueba '%s'...", key)
	_, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("error al eliminar objeto '%s': %w", key, err)
	}
	log.Printf("      Objeto eliminado.")
	return nil
}

func buildObjectKey(prefix, filename string) string {
	if prefix == "" {
		return filename
	}
	return prefix + "/" + filename
}

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	val := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch val {
	case "true", "1", "yes", "si":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
