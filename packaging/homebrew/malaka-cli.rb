class MalakaCli < Formula
  desc "100% offline .mlk file encryption, decryption, and inspection"
  homepage "https://github.com/leonardobetti/malaka"
  version "0.1.0-beta.1"
  license "AGPL-3.0-only"

  head do
    url "https://github.com/leonardobetti/malaka.git", branch: "main"
    depends_on "rust" => :build
  end

  on_macos do
    on_arm do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # Update from release SHA256SUMS.txt
    end

    on_intel do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # Update from release SHA256SUMS.txt
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # Update from release SHA256SUMS.txt
    end

    on_intel do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # Update from release SHA256SUMS.txt
    end
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args(path: "crates/malaka-cli")
    else
      bin.install "malaka-cli"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/malaka-cli --version")

    sample = testpath/"secret.txt"
    sample.write "malaka offline roundtrip"

    pipe_output("#{bin}/malaka-cli lock --passphrase-stdin #{sample}", "correct-horse-battery-staple\n")
    locked = testpath/"secret.mlk"
    assert_predicate locked, :exist?

    inspect_out = shell_output("#{bin}/malaka-cli inspect #{locked}")
    assert_match "Format Version: 1", inspect_out
    assert_match "Key Type:", inspect_out
    assert_match "Passphrase", inspect_out

    sample.delete
    pipe_output("#{bin}/malaka-cli unlock --passphrase-stdin #{locked}", "correct-horse-battery-staple\n")
    assert_predicate sample, :exist?
    assert_equal "malaka offline roundtrip", sample.read
  end
end
