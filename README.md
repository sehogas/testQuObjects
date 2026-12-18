# Prueba de QuObjects en Go

Pequeño programa en Go para validar conectividad y operaciones básicas S3 (HeadBucket, PutObject, ListObjectsV2, GetObject y DeleteObject) contra **QNAP QuObjects**.

## Configuración por defecto

- **Endpoint:** `https://tu-servidor-qnap:8010`
- **Bucket:** `mi-bucket`
- **Carpeta / Prefijo:** `mi-prefijo`
- **Path-Style:** habilitado (`UsePathStyle = true`)
- **TLS:** `InsecureSkipVerify = true` por defecto (para certificados autofirmados en red local)

## Uso en PowerShell

```powershell
$env:QUOBJECTS_ACCESS_KEY = "TU_ACCESS_KEY"
$env:QUOBJECTS_SECRET_KEY = "TU_SECRET_KEY"

go run .
```

### Opciones adicionales

Si quieres conservar el archivo de prueba subido en `mi-prefijo/` sin eliminarlo al final:

```powershell
go run . -cleanup=false
```

Si deseas sobreescribir parámetros por CLI:

```powershell
go run . -endpoint="https://tu-servidor-qnap:8010" -bucket="mi-bucket" -prefix="mi-prefijo" -insecure=true
```
