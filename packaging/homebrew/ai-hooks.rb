# Tap formula (koalabs-ai/homebrew-tap/Formula/ai-hooks.rb), filled for v0.2.0 from the release's
# checksums.txt; on a new release update version and the four sha256 values. Untested here: Homebrew is not installed on this machine.
class AiHooks < Formula
  desc "Command guard and output redactor that keep secrets out of AI agent transcripts"
  homepage "https://github.com/koalabs-ai/ai-hooks"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_darwin_arm64.tar.gz"
      sha256 "6e8b60b82433b7f052976cf686db6679001751dab10d49082f3c593dec0698b6"
    end
    on_intel do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_darwin_amd64.tar.gz"
      sha256 "bae7accec637c11b056023bb6de875042b03c4521bc0f889b1db9efe2f82e4d7"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_linux_arm64.tar.gz"
      sha256 "9be24594362230f51a87a567251c753b15b5567a9009a0386ee9792488fe1e60"
    end
    on_intel do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_linux_amd64.tar.gz"
      sha256 "3c52ac9714060eaf798da865c29a70b175f4704181ba5056573cd80d4f098acf"
    end
  end

  def install
    bin.install "ai-hooks"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ai-hooks version")
    assert_match "REDACTED:aws-access-key", pipe_output("#{bin}/ai-hooks redact", "AKIAIOSFODNN7EXAMPLE\n")
  end
end
