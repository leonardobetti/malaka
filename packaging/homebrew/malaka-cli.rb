class MalakaCli < Formula
  desc "100% offline .mlk file encryption, decryption, and inspection"
  homepage "https://github.com/leonardobetti/malaka"
  version "0.1.0"
  license "AGPL-3.0-only"

  head do
    url "https://github.com/leonardobetti/malaka.git", branch: "main"
    depends_on "rust" => :build
  end

  on_macos do
    on_arm do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "ad061a2624a1bf5645f15e87dfdcc598329b8480c4734e6f4da5295485856788"
    end

    on_intel do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "1d08bb026bfb7150b3e6ee630cdd6785bd255acc72b83001d96827e4e4465e4a"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "dc300571461f43e370ae23e89bdc913a4e9c06684721958d22c68cfad232c4e0"
    end

    on_intel do
      url "https://github.com/leonardobetti/malaka/releases/download/v#{version}/malaka-cli-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "73f4b96ea355602b3fd2e92adf48f6335ef3053ce560a4be7519582a559001e3"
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
    assert_match "Format Version: 2", inspect_out
    assert_match "Key Type:", inspect_out
    assert_match "Passphrase", inspect_out

    sample.delete
    pipe_output("#{bin}/malaka-cli unlock --passphrase-stdin #{locked}", "correct-horse-battery-staple\n")
    assert_predicate sample, :exist?
    assert_equal "malaka offline roundtrip", sample.read
  end
end
