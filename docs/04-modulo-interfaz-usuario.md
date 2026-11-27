# 📱 Módulo 4: Interfaz de Usuario y Generación QR

**Responsable:** Integrante 4  
**Módulos Clave:**
- `src/ui/services/qr.service.ts`
- `src/ui/index.html`

---

## 🎯 Responsabilidades del Módulo

1. **Servicio de Renderizado QR (`QrService`):**
   - Conversión de URIs `otpauth://` en Data URLs Base64 PNG compatibles con etiquetas `<img>`.
   - Soporte para exportación en SVG vectorial.
   - Nivel de corrección de error 'M' con márgenes optimizados para escaneo rápido con cámaras móviles.

2. **Panel Web Interactivo (`src/ui/index.html`):**
   - Vista paso a paso:
     1. Configuración de usuario y visualización del código QR y clave manual.
     2. Lista de códigos de respaldo de emergencia.
     3. Confirmación de activación con código de 6 dígitos.
     4. Simulador de inicio de sesión con botón de demostración de **Replay Attack**.
     5. Formulario de canje de códigos de respaldo.
