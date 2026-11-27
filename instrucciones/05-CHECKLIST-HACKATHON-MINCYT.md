# 🎯 CHECKLIST OFICIAL DE EVALUACIÓN — HACKATHON MINCYT 2026

Basado en la tabla de evaluación oficial de **27 ítems y 100 puntos** contenida en [PDF2.js viewer.pdf](file:///home/participante/Descargas/reto_otp/pdf/PDF2.js%20viewer.pdf).

---

## 📊 Matriz de Criterios y Puntuación

| Dimensión Evaluada | Ítems | Peso (%) | Pts Máx. | Estado Actual | Tareas Clave para Puntaje Máximo |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **1. Buenas Prácticas, Limpieza y Seguridad** | 7 | 15% | 15 pts | 🟢 12 / 15 | Subsanar dependencias de desarrollo (`npm audit fix`) y anonimizar identificadores de usuario en base de datos. |
| **2. Ejecución Técnica y Funcionalidad** | 4 | 25% | 25 pts | 🟡 19 / 25 | Conectar `motor-totp` nativo con HMAC-SHA256/512 y emitir tokens JWT asimétricos tras superar el desafío 2FA. |
| **3. Uso e Integración de Inteligencia Artificial** | 3 | 10% | 10 pts | 🔴 0 / 10 | **Oportunidad de oro (10 pts):** Crear módulo heurístico local que analice patrones anómalos o intentos fallidos distribuidos sin enviar datos al exterior. |
| **4. Impacto y Viabilidad** | 3 | 15% | 15 pts | 🟢 13 / 15 | Cero dependencia de servicios extranjeros; opera 100% en infraestructura nacional con SQLite local. |
| **5. Innovación y Creatividad** | 3 | 10% | 10 pts | 🟡 7 / 10 | Motor matemático propio con RFC 6238, generador/parser de URIs y códigos de respaldo de emergencia. |
| **6. Diseño y Experiencia de Usuario (UX/UI)** | 4 | 15% | 15 pts | 🟡 12 / 15 | Panel web funcional con QR interactivo y simulador de replay attack. Agregar vista de administración. |
| **7. Presentación** | 2 | 10% | 10 pts | 🟢 8 / 10 | Arquitectura documentada en `/instrucciones` y `/docs`, lista para defensa técnica ante el jurado. |
| **TOTAL** | **27** | **100%** | **100 pts** | **~71 / 100** | **Meta: Implementar los puntos pendientes para alcanzar los 100 puntos.** |

---

## 📝 Lista de Tareas Priorizadas (Roadmap a 100 Pts)

- [x] Motor matemático puro RFC 6238 con vectores de prueba oficiales (SHA1, SHA256, SHA512).
- [x] Cifrado en reposo AES-256-GCM para todos los secretos de usuario (`iv:authTag:ciphertext`).
- [x] Mitigación estricta de Replay Attacks mediante seguimiento de `last_used_step`.
- [x] Códigos de respaldo de emergencia con hash SHA-256 y un solo uso.
- [x] Persistencia en base de datos local SQLite (sin nubes propietarias).
- [x] Rate limiting en endpoints de verificación contra ataques de fuerza bruta.
- [x] Interfaz web interactiva con generación de código QR.
- [x] **P1:** Emisión de tokens firmados criptográficamente (JWT con claves asimétricas locales Ed25519) tras la verificación.
- [x] **P2:** Módulo heurístico / IA local para detección de anomalías y ataques distribuidos (10 pts).
- [x] **P3:** Consola administrativa para revocación de usuarios y visualización de registros de auditoría.
- [ ] **P4:** Anonimización de metadatos de usuario en base de datos.
- [ ] **P5:** Corrección de vulnerabilidades en dependencias dev de Vitest (`npm audit fix`).
