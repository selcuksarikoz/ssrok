class Ssrok < Formula
  desc "Blazing fast secure reverse proxy tunnel"
  homepage "https://github.com/selcuksarikoz/ssrok"
  version "0.3.0"
  
  if OS.mac?
    if Hardware::CPU.arm?
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.0/ssrok-darwin-arm64"
      sha256 "93b6e81c37f922894da85207e986e48420b8162160e00abf5c595b6f68bb1d3f"
    else
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.0/ssrok-darwin-amd64"
      sha256 "4cfe0c5d7a76ca60897de4c66317c5f65e987e0af82ad5c825102e8180b6fe4c"
    end
  elsif OS.linux?
    if Hardware::CPU.arm?
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.0/ssrok-linux-arm64"
      sha256 "e03739c164e6140a81baf22f94d0be7ca0e207436459199342953bde735bb01c"
    else
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.0/ssrok-linux-amd64"
      sha256 "bdb63e229567f4e62aabb51c4e3b26f93afbc57dda505d434987606bd354d329"
    end
  end

  def install
    bin.install Dir["*"].first => "ssrok"
  end

  test do
    system "#{bin}/ssrok", "--help"
  end
end
