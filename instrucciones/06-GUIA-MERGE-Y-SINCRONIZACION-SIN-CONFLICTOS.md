# 🔀 GUÍA MAESTRA DE MERGE Y SINCRONIZACIÓN SIN CONFLICTOS

Esta guía establece el protocolo obligatorio para sincronizar e integrar cambios entre todas las ramas del repositorio (**`main`**, **`herrera`**, **`diseño`**, **`feat/modulo-3-api`**, **`desarrollo`**) garantizando:
1. **Cero conflictos en la línea de tiempo** (sin pisar código ajeno).
2. **Preservación total de las herramientas y documentación** en todas las ramas.
3. **Mantenimiento continuo de los archivos en `/instrucciones`**.

---

## 📜 REGLA DE ORO: ACTUALIZACIÓN EN CADA INTERVENCIÓN Y COMMIT

> ### ⚠️ PROTOCOLO VINCULANTE PARA DESARROLLADORES E INTELIGENCIAS ARTIFICIALES
> 1. **ANTES de iniciar cualquier cambio o análisis:**  
>    Lee obligatoriamente [`instrucciones/00-LEEME-PRIMERO-IA.md`](./00-LEEME-PRIMERO-IA.md) y [`instrucciones/01-ESTADO-DEL-PROYECTO.md`](./01-ESTADO-DEL-PROYECTO.md).
> 2. **DURANTE la intervención:**  
>    Nunca modificar los contratos compartidos en `src/types/auth.types.ts` sin previo acuerdo del equipo.
> 3. **CON CADA COMMIT:**  
>    Actualiza obligatoriamente [`instrucciones/01-ESTADO-DEL-PROYECTO.md`](./01-ESTADO-DEL-PROYECTO.md) documentando:
>    - Qué se implementó o corrigió.
>    - Estado de las pruebas (`npm test`).
>    - Hash o mensaje del commit.
>    - Próximos pasos pendientes.
> 4. **DESPUÉS del commit:**  
>    Empujar los cambios a la rama remota correspondiente con `git push`.

---

## 🗺️ Mapa de Ramas del Proyecto

| Rama | Propósito | Responsable Principal | Estado de Integración |
| :--- | :--- | :--- | :---: |
| **`main`** | Rama oficial de integración, estable y lista para defensa. | Todo el equipo | 🟢 100% Desplegada |
| **`herrera`** | Rama de trabajo activa dedicada para desarrollos continuos. | Jose Herrera / Agente | 🟢 100% Desplegada |
| **`diseño`** | Rama enfocada en UX/UI, dashboard web, animaciones y QR. | Integrante 4 (UI/UX) | 🟢 100% Desplegada |
| **`feat/modulo-3-api`** | Rama enfocada en endpoints REST, tokens JWT y rate limiting. | Integrante 3 (Backend) | 🟢 100% Desplegada |
| **`desarrollo`** | Rama de sincronización base de desarrollo grupal. | Todo el equipo | 🟢 100% Desplegada |

---

## 🛡️ Principio Fundamental: *"Merge Local Antes de Tocar Main"*

Para que el merge hacia `main` nunca falle ni cause conflictos con el trabajo de otros compañeros:
> **NUNCA hagas `git merge` directo sobre `main` sin haber traído primero los cambios de `main` a tu rama de trabajo.**

El flujo seguro siempre sigue este orden:
```text
Tu Rama Local ⬅️ Merge desde origin/main (se resuelven conflictos aquí, en tu rama)
      ⬇️
Ejecutar pruebas (npm test -> 50 tests verdes)
      ⬇️
Actualizar /instrucciones/01-ESTADO-DEL-PROYECTO.md
      ⬇️
Pasar a main ⬅️ Merge fast-forward limpio desde Tu Rama
      ⬇️
Push a origin/main (¡cero conflictos garantizado!)
```

---

## 🚀 Paso a Paso: Cómo Integrar Cualquier Rama hacia `main`

Sigue estos 6 pasos exactos desde la terminal:

### Paso 1: Asegura que tu rama esté limpia y con tests verdes
```bash
# Verifica que no tengas archivos sueltos sin confirmar
git status

# Verifica que toda la suite de pruebas pase al 100%
npm test
```

### Paso 2: Descarga lo último de todas las ramas remotas
```bash
git fetch --all
```

### Paso 3: Integra lo último de `main` dentro de tu rama de trabajo
```bash
# Estando en tu rama (ejemplo: herrera, diseño, feat/modulo-3-api)
git merge origin/main
```
*Si no hubo cambios en `main`, dirá `Already up to date`.*  
*Si hubo cambios en `main` que no tocan tus archivos, Git los mezclará automáticamente sin pedir nada.*  
*Si hay conflicto en un archivo, resuélvelo en tu editor, guarda, ejecuta `npm test` y haz `git commit`.*

### Paso 4: Actualiza la bitácora en `/instrucciones`
Abre [instrucciones/01-ESTADO-DEL-PROYECTO.md](./01-ESTADO-DEL-PROYECTO.md) y añade una entrada con lo que estás integrando. Luego confírmalo:
```bash
git add instrucciones/01-ESTADO-DEL-PROYECTO.md
git commit -m "docs: actualizar estado del proyecto antes de merge a main"
```

### Paso 5: Sube tu rama actualizada a GitLab
```bash
# Sube a tu rama de trabajo (ejemplo: herrera)
git push origin <tu-rama>
```

### Paso 6: Pasa a `main` e integra de forma inmediata (Fast-Forward)
```bash
# 1. Cambia a main
git checkout main

# 2. Asegura que main local tenga lo último de origin/main
git pull origin main

# 3. Integra tu rama (será un merge limpio e instantáneo)
git merge <tu-rama>

# 4. Sube main a GitLab
git push origin main

# 5. Regresa a tu rama para seguir desarrollando
git checkout <tu-rama>
```

---

## 📋 Comandos Específicos por Rama

### A. Para la rama `herrera`:
```bash
git checkout herrera
git fetch --all
git merge origin/main
npm test
# (Actualizar instrucciones/01-ESTADO-DEL-PROYECTO.md si hubo cambios)
git push origin herrera
git checkout main
git merge herrera
git push origin main
git checkout herrera
```

### B. Para la rama `diseño`:
```bash
git checkout diseño
git fetch --all
git merge origin/main
npm test
git push origin diseño
git checkout main
git merge diseño
git push origin main
git checkout diseño
```

### C. Para la rama `feat/modulo-3-api`:
```bash
git checkout feat/modulo-3-api
git fetch --all
git merge origin/main
npm test
git push origin feat/modulo-3-api
git checkout main
git merge feat/modulo-3-api
git push origin main
git checkout feat/modulo-3-api
```

### D. Para la rama `desarrollo`:
```bash
git checkout desarrollo
git fetch --all
git merge origin/main
npm test
git push origin desarrollo
git checkout main
```

---

## 🔧 Protocolo ante Conflictos (Si llegan a ocurrir)

Si al ejecutar `git merge origin/main` Git indica `CONFLICT (content)`:

1. **Identifica los archivos en conflicto:**
   ```bash
   git status
   ```
2. **Abre el archivo en conflicto.** Verás las marcas estándar:
   ```text
   <<<<<<< HEAD (tus cambios en tu rama)
   código tuyo
   =======
   código que viene de main
   >>>>>>> origin/main
   ```
3. **Regla de resolución:**
   - Si el conflicto es en contratos (`src/types/auth.types.ts`), conserva las interfaces agregadas por ambos lados sin eliminar campos existentes.
   - Si el conflicto es en `/instrucciones`, conserva ambas secciones o concatena el historial cronológicamente.
   - Si el conflicto es en código de negocio, combina la lógica respetando las firmas de funciones.
4. **Prueba y confirma:**
   ```bash
   npm test
   git add <archivo-resuelto>
   git commit -m "fix(merge): resolver conflicto con origin/main"
   ```

---

## 🔄 Automatización de Verificación (`pre-commit`)

Para asegurar que ningún commit se realice sin verificar tests y estado:
```bash
# Puedes ejecutar manualmente la verificación rápida antes de commitear:
npm test && git status
```
Todos los integrantes y agentes deben garantizar que el estado de los tests sea siempre verde (`100% passing`).
