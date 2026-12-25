# Cómo contribuir

Gracias por ayudar a mejorar RenegadeSec-4B. Puedes escribir issues y PRs en español o en inglés.

*Issues and pull requests are welcome in English or Spanish.*

Al participar aceptas el [Código de Conducta](CODE_OF_CONDUCT.md). Si encontraste una vulnerabilidad, no abras un issue: sigue [SECURITY.md](SECURITY.md).

## Hacia dónde va el proyecto

RenegadeSec busca ser un asistente de seguridad **determinista**, al estilo de Wazuh: los datos se normalizan, las reglas deciden y cada resultado se puede explicar y repetir. El modelo redacta y explica; no decide.

Un cambio encaja si respeta estos principios:

1. **Decisión.** Un veredicto, ID, severidad o validación sale de código, reglas o catálogos, nunca solo del texto del modelo.
2. **Repetible.** La misma entrada, con las mismas versiones de reglas y catálogos, da el mismo resultado.
3. **Trazable.** Se puede saber qué regla se aplicó, con qué evidencia y con qué versión de la fuente.
4. **Tres estados.** Correcto, incorrecto y no verificado son distintos. La falta de datos no equivale a ninguno de los otros dos.
5. **Fallo visible.** Un error de red, de lectura o de formato se informa.

En los verificadores, el peor fallo es dar por válida una respuesta incorrecta. El segundo es corregir una correcta.

## Antes de empezar

- Busca si ya existe un issue o un PR sobre lo mismo.
- Para un arreglo pequeño, abre el PR directamente. Para una función nueva o un cambio grande, abre antes un issue.
- Las etiquetas [`good first issue`](https://github.com/renegadecrew/RenegadeSec-4B/labels/good%20first%20issue) y [`help wanted`](https://github.com/renegadecrew/RenegadeSec-4B/labels/help%20wanted) marcan tareas abiertas.

## Preparar el entorno

Para los verificadores no necesitas GPU ni descargar el modelo:

```bash
git clone https://github.com/renegadecrew/RenegadeSec-4B.git
cd RenegadeSec-4B
pip install pytest pyyaml
pytest tests
```

Para probar la aplicación completa necesitas además `transformers peft accelerate gradio`, y se recomienda una GPU:

```bash
python app/renegadesec_chat.py
```

## Dónde está cada cosa

| Ruta | Contenido |
|---|---|
| `app/verifiers.py` | Motor de reglas: ATT&CK, Sigma y decodificador de PowerShell |
| `app/renegadesec_chat.py` | Recuperación de datos, modelo e interfaz |
| `tests/` | Pruebas de los verificadores |
| `src/` | Generación del conjunto de datos |
| `eval/` | Métricas y resultados publicados |

## Reglas para los cambios

- **Verificadores:** cada regla necesita una prueba que la active y otra parecida que no. Un arreglo necesita una prueba que falle sin él. Compara el resultado completo.
- **Pruebas:** sin red, sin descargar el modelo y sin depender de la hora ni del orden.
- **Métricas:** `src/metrics.py` y `eval/metrics.py` deben ser idénticos.
- **Cifras del README:** deben coincidir con los archivos de `eval/`. Si cambias la forma de puntuar, vuelve a generar los resultados afectados.
- **Datos:** usa semillas fijas y fuentes ancladas a un commit. Los datos de evaluación nunca entran en el entrenamiento.
- **Fuentes nuevas:** indica su licencia en el PR y añádela a [NOTICE](NOTICE).
- No subas claves, datos personales ni muestras de malware ejecutables.

## Abrir el PR

1. Crea una rama desde `main` con un solo tema por PR.
2. Usa un título breve con prefijo: `fix(verifiers): …`, `feat(chat): …`, `docs: …`, `ci: …`.
3. Explica qué cambia, cómo lo probaste y qué límites quedan. No indiques que una prueba pasa si no la ejecutaste.

Después:

- GitHub Actions ejecuta las pruebas. En tu primer PR, alguien del proyecto debe autorizar la ejecución.
- CodeRabbit deja una revisión automática y pone etiquetas. Es una ayuda: si un comentario no aplica, responde por qué.
- La aprobación y la fusión las decide siempre una persona.

## Licencia de las contribuciones

Salvo que indiques lo contrario, lo que envíes se publica bajo la [licencia Apache 2.0](LICENSE) del proyecto, como establece su sección 5.
