---
name: stack-spec
description: Task specs for agents. Use before starting a task.
---

# stack-spec

Auto-create per task; skip trivial edits.

1. `find <key or words>`: `show ID`, or fill the template.
2. `put` it on stdin. Facts only. Close each `gap`; ask the user only `ask` lines.
3. `verify --spec ID --ac N`, `audit ID`, `close ID --summary S`.

Changed plan or dead-end: edit `show`, keep `rev`, `put`.
