---
name: stack-spec
description: Task specs. Use before starting a task.
---

# stack-spec

Auto-create per task; skip trivial edits.

1. `find <key or words>`: `show ID`, or fill the template.
2. `put` it on stdin. Facts only. Close each `gap`; ask the user `ask` lines.
3. `context PATHS` before editing.
4. `verify --spec ID --ac N`, `audit ID`, `close ID --summary S`.

New plan or dead-end: edit `show`, `put`.
