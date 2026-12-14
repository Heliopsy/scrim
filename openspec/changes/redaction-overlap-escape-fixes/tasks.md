## 1. Redactor

- [x] 1.1 Own forms win over a whole multi-word value and over its enclosing replacement
- [x] 1.2 Enclosing replacements are widened to whole JSON escapes and UTF-8 characters

## 2. Tests

- [x] 2.1 Regression tests for both CI inputs, watched failing on main
- [x] 2.2 CI seeds added to the proptest regression files
- [x] 2.3 Siblings found with raised case counts fixed and seeded: a short value before an email,
  another occurrence of the same value, an own form that yields in turn
- [x] 2.4 The equivalence oracle recognises case-suffixed placeholders
