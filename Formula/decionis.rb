class Decionis < Formula
  desc "Economic circuit breakers and execution gates for autonomous systems"
  homepage "https://decionis.com"
  url "https://registry.npmjs.org/decionis/-/decionis-0.3.0.tgz"
  sha256 "81f970e4e31b124a7c535f8caa703347256e11f60d1f2f338a9f3c6fba0bebf9"
  license "UNLICENSED"

  depends_on "node@20"

  def install
    system "npm", "install", *std_npm_install_args(libexec)
    bin.install_symlink libexec/"bin/decionis"
  end

  test do
    assert_match "decionis", shell_output("#{bin}/decionis --help")
  end
end
