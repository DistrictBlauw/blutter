# B(l)utter
Flutter Mobile Application Reverse Engineering Tool by Compiling Dart AOT Runtime

Currently the application supports only Android libapp.so (arm64 only).
Also the application is currently work only against recent Dart versions.

For high priority missing features, see [TODO](#todo)


## Environment Setup
This application uses C++20 Formatting library. It requires very recent C++ compiler such as g++>=13, Clang>=16.

I recommend using Linux OS (only tested on Deiban sid/trixie) because it is easy to setup.

### Debian Unstable (gcc 13)
**_NOTE:_**
Use ONLY Debian/Ubuntu version that provides gcc>=13 from its own main repository.
Using ported gcc to old Debian/Ubuntu version does not work.

- Install build tools and depenencies
```
apt install python3-pyelftools python3-requests git cmake ninja-build \
    build-essential pkg-config libicu-dev libcapstone-dev libssl-dev
```

### Windows
- Install git and python 3
- Install latest Visual Studio with "Desktop development with C++" and "C++ CMake tools"
- Install required libraries (libcapstone and libicu4c)
```
python -m pip install requests pyelftools
python scripts\init_env_win.py
```
- Start "x64 Native Tools Command Prompt"

### macOS Sequoia
- Install XCode
- Install required tools
```
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

### macOS Ventura and Sonoma (clang 16)
- Install XCode
- Install clang 16 and required tools
```
brew install llvm@16 cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## Usage
Extract "lib" directory from apk file
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```
The blutter.py will automatically detect the Dart version from the flutter engine and call executable of blutter to get the information from libapp.so.

If the blutter executable for required Dart version does not exists, the script will automatically checkout Dart source code and compiling it.

## Update
You can use ```git pull``` to update and run blutter.py with ```--rebuild``` option to force rebuild the executable
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir --rebuild
```

## Output files
- **asm/**: libapp assemblies with symbols
- **blutter_frida.js**: Frida script template for the target application
- **objs.txt**: nested dump of objects reached from the Object Pool
- **pp.txt**: Dart Object Pool entries
- **ida_script/addNames.py** and **ida_script/ida_dart_struct.h**: IDA importer and its streamed type/record data. Keep both files together. The importer checks the input SHA-256 before changing the database; legacy exports without an identity are still accepted with a warning.

Blutter refuses a non-empty output directory so that artifacts from separate runs cannot be mixed. Choose a new or empty directory for each run.

## Directories
- **bin** contains Blutter executables keyed by Dart version, target, pointer mode, and snapshot hash
- **blutter** contains the C++ source and requires the matching Dart VM library
- **build** contains generated build projects
- **dartsdk** contains configuration-specific Dart SDK checkouts
- **external** contains third-party libraries for Windows
- **packages** contains built static Dart VM libraries and headers
- **scripts** contains build scripts and the shared IDA importer
- **tests** contains offline build/import checks and opt-in native smoke tests

## Tests
Run Python checks without loading user site packages:
```
python -I -B tests/test_build_inputs.py -v
python -I -B tests/test_ida_import.py
python -I -B -S tests/test_ida_import.py GeneratorTest
python -I -B tests/test_native_export.py
```
The IDA integration tests require a working IDA 9.5 idalib installation. Native smoke tests are skipped unless `BLUTTER_TEST_EXE` points to a local build; `BLUTTER_TEST_LIBAPP` optionally enables real export checks with a matching fixture. The test suite does not replace a C++ build or a real Flutter sample.

## Generating Visual Studio Solution for Development
Run from an x64 Visual Studio Developer Command Prompt. `--vs-sln` generates the solution and keeps an APK-extracted `libapp.so` beside the output so later debug launches can still open it.
```
python blutter.py path\\to\\lib\\arm64-v8a build\\vs --vs-sln
```

## TODO
- More code analysis
  - Function arguments and return type
  - Some psuedo code for code pattern
- Generate better Frida script
  - More internal classes
  - Object modification
- Obfuscated app (still missing many functions)
- Reading iOS binary
- Input as apk or ipa
