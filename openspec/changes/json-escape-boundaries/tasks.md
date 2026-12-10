## 1. JSON escape boundaries

- [x] 1.1 Redactor and whole-word matching skip matches that cut a `\uXXXX` escape
- [x] 1.2 Guard and its oracle skip occurrences that cut one
- [x] 1.3 Test: hex values inside escapes of Cyrillic text and a surrogate pair keep the body valid JSON, the standalone value is replaced, both engines
- [x] 1.4 docs/limitations.md
