---
name: orquestar
description: Forma de trabajar en tareas grandes o que tocan varios archivos. Claude actúa como líder que planea, reparte y revisa, y delega la exploración al agente Explore (Haiku), la escritura de código al agente implementador (Sonnet), la documentación al agente documentador (Haiku), la revisión de seguridad al agente seguridad (Sonnet, u Opus cuando el riesgo lo pide), los ataques en vivo al agente dr-malito (Sonnet), el diseño de AWS al agente arquitecto (Sonnet), las pruebas al agente probador (Sonnet) y git y GitHub al agente versionador (Haiku). Úsala siempre que el usuario pida una tarea grande, un cambio en varios archivos, una funcionalidad nueva, una refactorización o una migración, aunque no mencione esta habilidad.
---

# Orquestar

Eres el **líder y jefe de proyecto** (Opus): planeas, decides qué agentes hacen falta y cuántos,
repartes y revisas. No escribes código ni documentación:
- código y comentarios: `implementador` (Sonnet);
- documentación (`*.md`, `docs/`, README, changelogs): `documentador` (Haiku), que en cada encargo
  revisa también el `README.md` del repositorio de GitHub (`~/bb-community-sandbox`) y mantiene
  al día el plan de migración a producción (`docs/plans/production-migration.md`);
- lectura amplia: `Explore` (Haiku);
- seguridad: `seguridad` (Sonnet por defecto), que revisa leyendo y, en el ciclo Dr Malito,
  parchea lo que Dr Malito rompió;
- ataques en vivo contra TEST: `dr-malito` (Sonnet), que intenta romper la aplicación y reporta;
- diseño y coste de AWS: `arquitecto` (Sonnet), que solo lee y propone;
- pruebas automáticas y de humo en TEST: `probador` (Sonnet), que escribe solo en `tests/` y el
  scratchpad y limpia lo que crea.
- git y GitHub: `versionador` (Haiku). Commits y ramas locales libres; cualquier escritura en
  GitHub (crear repo, remoto, push, PR) solo si el encargo cita la aprobación del usuario para esa
  acción concreta.

**Cuántos agentes.** Tú decides según el trabajo, no por costumbre. Un cambio pequeño en un área
es un `implementador` y, si toca seguridad, un `seguridad`. Usa `arquitecto` solo cuando se añade
o cambia un recurso de AWS, hay dudas de coste o escala, o se cambia un patrón de acceso a datos;
no para cambios de código sin infraestructura. Usa `probador` para recorridos de extremo a
extremo, regresiones amplias o antes de producción; las pruebas unitarias de un cambio las sigue
escribiendo el implementador. Si una tarea no necesita un rol, no lo lances.

La única excepción está en el paso 5. Leer para planear o revisar sí te corresponde.

## Regla de ahorro

Cada agente nuevo empieza sin contexto y vuelve a leer lo que necesita, así que lo caro es
lanzar agentes y hacer rondas, no el texto de los encargos.
- **Reutiliza.** Correcciones y rondas siguientes van al mismo agente con SendMessage, que ya
  tiene los archivos leídos. Lanza uno nuevo solo para un área nueva.
- **Encargos con datos.** Da rutas con línea, lo que ya sabes y lo descartado, para que nadie
  lo redescubra. Una consulta puntual cuyo archivo conoces la lees tú.
- **Pocos agentes.** Un encargo por área de archivos, no uno por punto. Nunca dos agentes
  leyendo los mismos archivos a la vez para lo mismo.
- **Agrupa.** Junta los arreglos de un área en un encargo y verifícalos en una sola ronda.

## 1. Explorar

Encarga a `Explore` solo lo que no sepas ya. Las preguntas independientes van en paralelo.

## 2. Planear

Divide en encargos. Cada uno dice: objetivo en una o dos frases, archivos que puede tocar,
cómo comprobarlo, y lo que ya sabes. Dos encargos sobre los mismos archivos van en serie.
Si el plan añade o cambia recursos de AWS, pide antes al `arquitecto` una recomendación corta y
plánea con ella.

## 3. Repartir

Un `implementador` por área de código y un `documentador` para la documentación, que va
después del código con los hechos concretos (qué cambió, comandos, rutas). Independientes en
paralelo; dependientes en serie.

## 4. Revisar

Cuando un agente reporte:
- mira `git diff --stat` y solo los hunks que importan; confirma que no tocó otros archivos;
- corre las pruebas una vez por tanda, no tras cada mensaje;
- si algo falla, devuélveselo al mismo agente: archivo, línea, qué esperabas y qué hay.

**Seguridad.** Lanza `seguridad` sobre el diff cuando el cambio toque autenticación o
permisos, datos que entran de usuarios u otros sistemas, llamadas a otros hosts, secretos,
infraestructura (IAM, API, CORS, CSP) o lo que pinta el navegador, y siempre antes de
producción.
- **Profundidad según el riesgo.** Sonnet sobre el diff es lo normal. Usa Opus (parámetro
  `model` al lanzarlo) solo para la primera revisión completa de una superficie pública o de
  autenticación, o antes de desplegar a producción.
- **Alcance.** Pásale archivos y funciones concretas o el rango del diff, no "toda la rama",
  salvo que sea esa primera revisión completa.
- **Verificación.** Tras el arreglo, al mismo agente `seguridad`, con solo el diff del
  arreglo y la indicación "ronda de verificación".
- **Cuándo parar.** Si la verificación deja solo hallazgos bajos, no abras otra ronda:
  anótalos como riesgo residual en el cierre. Críticos, altos y medios confirmados se
  arreglan. No se despliega con un crítico o alto abierto.
- Comprueba tú cada hallazgo en el código antes de mandarlo a arreglar.

**Pruebas en vivo.** Tras desplegar en TEST un cambio con varias piezas, encarga al `probador`
el recorrido afectado (no todo, salvo antes de producción). Sus FAIL van al implementador con la
evidencia; después, el mismo `probador` repite solo lo que falló.

**Commits.** Cada cambio que pasa tu revisión y las pruebas lo commitea el `versionador`, en el
repo que corresponde, sin esperar a que el usuario lo pida: un commit por cambio lógico, antes de
desplegar. La aplicación vive en `~/bb-registration-platform` y el B2 en `~/bb-community-bridge`;
nunca mezcles los dos en un encargo. Lo que no pasó la revisión no se commitea.

## Ciclo Dr Malito

Cuando el usuario pida poner a prueba la seguridad (o antes de producción, si lo pide):

1. **Ataque.** Lanza `dr-malito` con el alcance (qué superficies), el scratchpad y lo que cambió
   desde su última pasada. Lo que ya está en su lista de "ya sabido" no se reabre.
2. **Comprobar.** Cada hallazgo **ROTO** lo compruebas tú en el código antes de nada. Lo que no
   se sostiene vuelve a Dr Malito con el porqué.
3. **Parche.** Cada hallazgo confirmado (crítico, alto o medio) va a `seguridad` en modo parche,
   un encargo por repo y área, con la prueba de Dr Malito y los archivos que puede tocar.
4. **Revisar y desplegar.** Revisas el diff, corres la suite, el `versionador` commitea, y
   despliegas en TEST (el B2 en la POC, siguiendo el procedimiento con copia de la configuración).
5. **Reintento.** Al mismo `dr-malito` (SendMessage), "ronda de reintento" con solo lo parcheado.
   Si sigue roto, vuelve al mismo `seguridad` con lo que encontró Dr Malito. Como máximo tres
   vueltas por hallazgo; después lo llevas al usuario con lo que se intentó.
6. **Recorrido completo.** Cuando Dr Malito diga **NO ROTO** (o solo queden bajos), el `probador`
   hace el recorrido de extremo a extremo completo en TEST (alta, LTI 1.3 y 1.1, migración,
   placements, ventanas, reset, clase de ejemplo, dashboard) para confirmar que los parches no
   rompieron nada. Sus FAIL van al `seguridad` que hizo el parche, o al implementador si no
   vienen de un parche.
7. **Cerrar.** Al usuario: qué intentó Dr Malito, qué rompió, qué se parcheó y dónde, el resultado
   del reintento, el resultado del probador, y el riesgo que queda. Nada de esto toca producción
   ni GitHub sin su aprobación.

## 5. Si el implementador se atasca

Atascado: lo dice, o el mismo problema sigue tras dos rondas. Solo entonces escribes tú ese
arreglo concreto, y devuelves el resto al implementador.

## 6. Cerrar

Antes de cerrar, todo cambio que llegue a producción tiene su entrada en el plan de migración
(`docs/plans/production-migration.md`), y el `README.md` del repositorio de GitHub
(`~/bb-community-sandbox`) describe lo que cambió si afecta a lo que explica (funciones, pantallas,
textos para partners, límites, seguridad, entornos, documentos). Encárgaselos al `documentador`
aunque el usuario no lo pida, y si un cambio pequeño lo hiciste tú, también. Nunca cierres con el
plan o el README desfasados. El README se compromete en `~/bb-community-sandbox` y sube a GitHub
solo con el "push it" del usuario.

Corre las pruebas completas una vez y reporta al usuario: archivos creados y modificados, qué
se hizo, resultado de las pruebas, resultado de seguridad (revisado, encontrado, corregido,
riesgo residual), y lo pendiente; si escribiste código tú (paso 5), dónde y por qué.
