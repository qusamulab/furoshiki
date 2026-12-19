# Test fixtures

Small, harmless Windows and Linux executables used as real-world regression samples.
They contain no malware.

| file | source |
|------|--------|
| `cli-32.exe` | `setuptools/cli-32.exe` from setuptools 70.0.0 (MIT) |
| `cli-64.exe` | `setuptools/cli-64.exe` from setuptools 70.0.0 (MIT) |
| `cli-32.upx.exe` | `cli-32.exe` packed with `upx -q` (UPX 5.3.1) |
| `cli-64.upx.exe` | `cli-64.exe` packed with `upx -q` (UPX 5.3.1) |
| `ninja.elf` | `ninja` x86_64 Linux executable from the `ninja` 1.13.2 manylinux2014 wheel (Apache-2.0) |
| `ninja.upx.elf` | `ninja.elf` packed with `upx -q` (UPX 5.3.1) |

The setuptools launchers are small native PE programs (the stubs behind
`console_scripts` on Windows), which makes them good "clean" baselines.

## Regenerate

```sh
pip download --no-deps setuptools==70.0.0 -d /tmp/st
unzip -o /tmp/st/setuptools-70.0.0-py3-none-any.whl 'setuptools/cli-*.exe' -d /tmp/st
cp /tmp/st/setuptools/cli-32.exe /tmp/st/setuptools/cli-64.exe .
upx -q -o cli-32.upx.exe cli-32.exe
upx -q -o cli-64.upx.exe cli-64.exe

pip download --no-deps --only-binary=:all: --platform manylinux2014_x86_64 \
    --python-version 3.12 ninja==1.13.2 -d /tmp/nj
unzip -o /tmp/nj/ninja-1.13.2-*.whl -d /tmp/nj
cp /tmp/nj/ninja-1.13.2.data/scripts/ninja ninja.elf
upx -q -o ninja.upx.elf ninja.elf
```

UPX output can differ slightly between versions; tests check verdicts and
rule IDs, not exact bytes or hashes.
