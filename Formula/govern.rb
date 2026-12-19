# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agent-safe-pipeline/tree/master/govern"
  version "2.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "4ef2aa2da990ada36d4f3f2c16e3137cbb64fe896b35751871211788aef96592"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "523c5f98b4c6b100d919621fca6209f0d8f41b4f344cfd7ae20f519db2ab6a04"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "51d93f9cc59faa97054fef8e6a2c036efc584efad97b5b50cad482eaa4788b5a"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "2cb6201176b57d7b3452c7c008b72aef08792d7cd6d7d93df25a2b15fe476225"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"govern"
  end

  test do
    assert_equal "govern #{version}", shell_output("#{bin}/govern version").strip
    # A shadow step without a key is inert: the command runs, nothing is
    # recorded, and the step ends with the command's own exit code.
    assert_match "shadow", shell_output("#{bin}/govern run --mode shadow --host generic -- true")
  end
end
