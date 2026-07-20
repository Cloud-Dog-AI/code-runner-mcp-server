"""Sandbox security controls (W28I-1235).

- ``output_scan``  — CR-DEF-003: PS-99 leakage scan + redaction of stdout/stderr/files_out
  before they are returned to the caller or persisted via cloud_dog_storage.
- ``pre_exec_gate`` — CR-DEF-006: minimal pre-execution static gate (size/pattern/AST).
- ``provenance``   — CR-DEF-007: sandbox image signature/provenance verification.
"""
