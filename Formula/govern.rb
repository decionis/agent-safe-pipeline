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
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "9eb6cd61f5f5c0039aaa5c13e77dd87dc9edafe8e52affba777e1e4b612a7bbc"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "893d902b0b4bc06fa7e392114b4aa9e64dd0083c3ca5f0b7f892721eb8e6b631"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "dfa2e66bd911138bf1fb491f9c0c021944ffb8b59bb51d7e772d3a486b19088c"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "88da7ab7b06a3e47923906ed0c997b5f9237632133b553cc8c27b2aff1c3650a"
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
