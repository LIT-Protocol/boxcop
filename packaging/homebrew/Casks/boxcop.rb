cask "boxcop" do
  version "1.1.1"
  sha256 "43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821"

  url "https://github.com/LIT-Protocol/boxcop/releases/download/v#{version}/BoxCop-#{version}-arm64.dmg"
  name "BoxCop"
  desc "Local guardrails for AI coding agents and package installs"
  homepage "https://boxcop.litprotocol.com/"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :sonoma

  app "BoxCop.app"

  uninstall quit: "local.sentinel.endpoint"

  zap trash: [
    "~/Library/Application Support/BoxCop",
    "~/Library/Caches/local.sentinel.endpoint",
    "~/Library/HTTPStorages/local.sentinel.endpoint",
    "~/Library/Preferences/local.sentinel.endpoint.plist",
  ]

  caveats <<~EOS
    Before uninstalling or zapping BoxCop, open BoxCop -> Settings ->
    "Remove BoxCop's integrations" so ~/.npmrc, agent hooks, and the macOS
    network filter are cleanly restored.

    Network extension history under
    /Library/Application Support/BoxCopNetwork.noindex requires administrator
    privileges to remove manually.
  EOS
end
