# Installs from the ISO in QEMU, without KVM and without a network: hours on a busy machine, never seen to the end. See iso-test.py.
# nix build -L .#checks.x86_64-linux.iso
{ runCommand, python3, qemu_test, openssh, OVMF, iso }:
runCommand "slopwall-iso-test" { nativeBuildInputs = [ python3 qemu_test openssh ]; } ''
  export HOME=$PWD
  python3 -u ${./iso-test.py} ${iso}/iso/*.iso ${OVMF.fd}/FV/OVMF.fd | tee $out
''
