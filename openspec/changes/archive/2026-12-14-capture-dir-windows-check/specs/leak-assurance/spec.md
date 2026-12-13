## ADDED Requirements

### Requirement: Capture directory checked before writing on Windows

On Windows the data plane SHALL refuse to open a capture directory that is a reparse point
(symbolic link or junction), that is owned by an account other than the current user, SYSTEM or
Administrators, or whose DACL grants any other account access, by the same rule the control plane
applies to `proxy.capture.dir`. It SHALL read the owner and DACL of the directory entry itself.

#### Scenario: Directory others can read

- **WHEN** the capture directory's DACL grants Everyone read access
- **THEN** the data plane refuses to start capture, naming the directory and the accounts granted

#### Scenario: Junction as the capture directory

- **WHEN** the capture directory is a junction to a private directory
- **THEN** the data plane refuses it as a reparse point

#### Scenario: Private directory

- **WHEN** the capture directory's DACL grants only the current user and SYSTEM
- **THEN** the data plane opens it and writes captures
