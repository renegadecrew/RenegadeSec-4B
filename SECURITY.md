# Política de seguridad

*Reports are welcome in English or Spanish.*

## Versiones con soporte

Se corrigen la rama `main` y la versión publicada más reciente, `v1.0`.

## Cómo informar de una vulnerabilidad

**No abras un issue ni un PR público.** Usa el [informe privado de GitHub](https://github.com/renegadecrew/RenegadeSec-4B/security/advisories/new).

Incluye, si puedes:

- El commit o la versión afectada.
- La entrada o los pasos exactos para reproducirlo.
- El resultado que obtienes y su impacto.

No incluyas datos personales, credenciales reales ni información de terceros.

Este es un proyecto voluntario y no garantiza un plazo de respuesta. Cuando haya un arreglo, se publicará con reconocimiento a quien informó, si así lo desea.

## Qué se considera una vulnerabilidad

- Ejecución de código o acceso a archivos a través de la aplicación, los verificadores o los scripts.
- Ejecución del contenido que el decodificador de PowerShell solo debe mostrar como texto.
- Una entrada que bloquee la aplicación con poco esfuerzo, por ejemplo mediante una expresión regular.
- Inyección de instrucciones, desde el usuario o desde los registros recuperados, que anule las reglas del sistema o los verificadores.
- Exposición de claves, tokens o datos de otras personas.

## Qué va en un issue normal

- Un ID de ATT&CK mal corregido, una regla Sigma mal validada o una respuesta imprecisa del modelo. Usa la plantilla **Veredicto equivocado**.
- Fallos en las fuentes externas, como SigmaHQ o MITRE. Infórmalos en su propio proyecto.

## Uso responsable

RenegadeSec es una herramienta de defensa y aprendizaje. Revisa cada regla y cada resultado antes de usarlo en producción.
