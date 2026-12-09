# cpm

[English README](README.md)

cpm (Curl Package Manager) は、PATH 上の CLI ツールを調べ、手動で導入したスタンドアロンのツールを見つけて管理するための CLI です。Homebrew、Cargo、npm などと併用し、配布元のインストールスクリプトや GitHub Releases から個別に導入したツールを把握できます。

## cpm のインストール

Rust 1.89 以降と OS のリンカーが必要です。このリポジトリを取得し、ルートディレクトリで実行します。

```sh
cargo install --path . --locked
cpm --help
```

Cargo は cpm 本体を Cargo の bin ディレクトリ (通常は `~/.cargo/bin`) に入れます。

### cpm がインストールしたツールを PATH に通す

cpm で入れたツールをコマンド名で実行するために、現在の zsh または Bash の端末で以下を実行します。

```sh
export PATH="$PATH:$HOME/.local/share/cpm/bin"
```

`XDG_DATA_HOME` に絶対パスを設定している場合は、代わりにこちらを実行します。

```sh
export PATH="$PATH:$XDG_DATA_HOME/cpm/bin"
```

次回以降の端末でも使うには、該当する行をシェルの起動設定ファイルに追記します。zsh は `~/.zshrc`、Bash は現在使っている設定ファイル (通常は `~/.bashrc`、ログインシェルでは `~/.bash_profile` など) です。設定を読み込むには新しい端末を開きます。インストール後に `command -v example` の `example` を実際のコマンド名に置き換えて実行すると、シェルが使う実行ファイルのパスを確認できます。

## CLI ツールの発見と登録

```sh
cpm scan
cpm scan --all
cpm scan --include-system --json
cpm list --unmanaged
cpm info example
cpm adopt example --path /absolute/path/to/example --version 1.2.3 --dry-run
cpm adopt example --path /absolute/path/to/example --version 1.2.3
cpm list --json
cpm untrack example --path /absolute/path/to/example
```

| コマンド | 表示するもの |
| --- | --- |
| `cpm scan` / `cpm list --unmanaged` | cpm に未登録の未管理候補。 |
| `cpm scan --all` | 管理元が判明した CLI、判定不能の項目、登録済みの CLI を含む検出結果。PATH の警告の詳細も表示します。 |
| `cpm scan --include-system` | 全件表示に加え、OS 所有のコマンドも表示。 |
| `cpm info <name>` | 指定した CLI の実行ファイル、管理元の根拠、登録情報。 |
| `cpm list` | cpm の登録済み CLI。 |

| 判定 | 意味 |
| --- | --- |
| `managed` | パッケージマネージャー、OS、cpm などの所有を裏付ける情報があります。 |
| `unmanaged_candidate` | 実行ファイルは見つかりましたが、対応する管理元の根拠がありません。登録前に導入元を確認してください。 |
| `unknown` | 所有権を確認できない手がかりがあるか、リンク切れや絶対パスで指定されたインタープリターの欠落があります。 |

結果は PATH の順に並び、同じ名前でも実行ファイルのパスが異なれば別々に表示されます。PATH に同じディレクトリが複数回現れる場合は最初の位置を使います。対象を特定したい場合や、PATH 外の実行ファイルを調べたい場合は `--path` を使います。

`adopt` は未管理候補を Tracking (追跡) として登録します。実行ファイルのパスとリンク先に加え、任意の `--version` と `--source` を記録できます。Tracking は更新・削除の権限を持ちません。`untrack` は登録を解除し、実行ファイルを残します。cpm 専用 bin に残ったファイルを片付ける場合は手動で扱ってください。

### パッケージマネージャー本体と管理関係

`brew`、`uv`、`bun`、`rustup`、`mise`、`asdf`、`pnpm` などの本体も、他の CLI と同様に所有元の根拠で判定します。例えば、Homebrew が導入した `mise` は Homebrew 管理です。手動で導入した `mise` は未管理候補になり得ます。自己更新機能の有無は判定に影響しません。macOS のサードパーティのインストールレシートは外部管理元の根拠になります。OS が所有する CLI は引き続き管理対象外です。

```sh
cpm info brew
cpm info nvm
cpm adopt nvm --dry-run
cpm graph
cpm graph --json
```

nvm はインストール先の `nvm.sh` を読み取り、シェル関数の定義として検出します。スクリプトや起動設定は実行せず、現在のシェルに読み込まれているかは判定しません。手動導入した nvm の定義は追跡できます。シェル関数の Managed インストール、更新、削除や、実行中のシェルで定義された任意の関数の列挙は対象外です。

グラフではコマンドごとのパスと管理元を別のノードにします。所有を確認できた関係は `owns`、確認できない手がかりは `possible_owner` です。本体を裏付ける記録がある場合に `provides` を表示します。同名のコマンドが複数あるときも、パスごとに判定します。管理元ノードはマネージャーの種類ごとにまとめます。JSON の辺の両端は `nodes` の 0 始まりの位置です。

## cpm によるインストール、更新、削除

`install` はローカルのネイティブ実行ファイル、または GitHub Releases の非圧縮アセットなどを指す HTTPS の直接 URL を受け付けます。配布元から信頼できる経路で SHA-256 を取得し、`--dry-run` で配布元と保存先を確認してください。ローカルファイルの種類は `file` で確認できます。SHA-256 は macOS の `shasum -a 256` または Linux の `sha256sum` で計算し、配布元の値と照合できます。

```sh
cpm install ./example --name example --sha256 "$EXAMPLE_V1_SHA256" --version 1.2.3 --dry-run
cpm install ./example --name example --sha256 "$EXAMPLE_V1_SHA256" --version 1.2.3
cpm upgrade example --source ./example-v2 --sha256 "$EXAMPLE_V2_SHA256" --version 2.0.0 --dry-run
cpm upgrade example --source ./example-v2 --sha256 "$EXAMPLE_V2_SHA256" --version 2.0.0
cpm uninstall example --dry-run
cpm uninstall example
```

`install` は、配布元、SHA-256、ファイルの識別情報を Managed (管理) として記録します。インストール先にファイルがある場合は上書きしません。更新と削除では、登録時のパス、デバイス、inode、パーミッション、SHA-256 を照合します。他の管理元を示す情報が見つかった場合は処理を中止します。

### 更新を確認して適用する

```sh
cpm outdated                 # 登録済みの CLI を確認
cpm outdated example --json  # 1 件を JSON で確認
cpm upgrade --dry-run        # 適用できるバイナリ更新を確認
cpm upgrade                  # 適用できるバイナリ更新を一括適用
cpm upgrade example          # 1 件だけ更新
```

GitHub Releases の直接 URL から導入した Managed の単体バイナリは、登録済みリポジトリの最新安定版を確認します。元と同じ配布ファイル名を使い、ファイル名にリリースのバージョンが入っている場合は、その部分の変更にも対応します。新しいバージョンと GitHub が公開する SHA-256 を確認できた場合に、取得したバイナリを検証して入れ替えます。`releases/latest/download` から導入する場合は、比較に使うバージョンを `--version` で記録してください。対象ファイルを一意に選べない場合、旧版やプレリリースしか見つからない場合、同じバージョンで SHA-256 が変わった場合は手動確認が必要です。 [GitHub の配布ファイル API](https://docs.github.com/en/rest/releases/assets)

インストールスクリプトは `outdated` で前回確認した内容との差分の有無を表示します。同じスクリプトが内部で新しいバージョンを取得する場合もあります。`cpm upgrade example` で対象を指定すると、内容確認と承認を経て実行できます。一括更新は条件を満たしたバイナリが対象です。更新確認はコマンドを実行したときに行います。

### 古いバージョンに戻す

```sh
cpm downgrade example v1.2.3 --dry-run
cpm downgrade example v1.2.3
```

GitHub Releases から導入した Managed の単体バイナリは、現在より古い安定版のタグを指定して戻せます。タグに `v` が付いている場合はそのまま指定します。登録済みのリポジトリで対応する配布ファイルと SHA-256 を確認し、実行ファイルの置き換え後に登録バージョンを更新します。`releases/latest/download` から導入した場合は、数値で比較できるバージョンの記録が必要です。該当ファイルや SHA-256 がないリリース、インストールスクリプト、Tracking 登録は対象外です。アプリのデータや設定は保持します。 [GitHub のタグ指定 API](https://docs.github.com/en/rest/releases/releases#get-a-release-by-tag-name)

### チェックサムを指定して更新する

実行ファイルを指定して更新する場合は、新しいファイルの SHA-256 が必要です。`--source` を省略すると、登録済みのバイナリ配布元を使います。インストーラーから単体バイナリに切り替える場合は、その配布元を指定してください。複数の CLI をバイナリで更新するには `cpm upgrade --manifest upgrades.json` を使います。JSON 配列の各項目には一意な `name` と `sha256` が必要です。`source` で配布元を変更し、`version` で更新後のバージョンを記録できます。相対パスは現在の作業ディレクトリを基準に解決します。

```json
[
  {
    "name": "example",
    "source": "./example-v2",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "version": "2.0.0"
  }
]
```

この SHA-256 は記入例です。実際には配布元の値に置き換えてください。一括更新は CLI ごとに確定するため、途中で失敗しても、その前に成功した更新は残ります。

### パッケージマネージャーの削除前に影響を確認する

cpm が所有するマネージャー本体は、`cpm uninstall <名前> --dry-run` で削除の影響を確認できます。PATH 上の所有情報に加え、既知のインストール先も調べます。候補のマネージャーと同名で本体を照合できない場合は、予防的な確認であることを表示します。独自の構成などで依存ツールをすべて確認できない場合や、依存ツールが見つかった場合は、`--keep-dependents` を付けて削除を明示します。削除するのは cpm の登録済み実行ファイルだけで、配下のファイルと登録情報は残ります。配布元のアンインストーラーやディレクトリの一括削除は行いません。

### cpm 本体を管理する

```sh
cpm self install --dry-run
cpm self install
cpm self check
cpm self update --dry-run
cpm self update
cpm self update ./cpm-new --sha256 "$CPM_SHA256" --dry-run
cpm self update ./cpm-new --sha256 "$CPM_SHA256"
```

`self install` は実行中の cpm 本体を専用ディレクトリ (既定値は `~/.local/share/cpm/bin/cpm`) にコピーして登録します。PATH の先頭側に別の cpm がある場合は、管理下のコピーをフルパスで指定できます。`self check` は最新の公式安定版を調べます。引数なしの `self update` は OS と CPU に合う macOS または Linux のバイナリを選び、GitHub の SHA-256 を検証して管理下のコピーと登録バージョンを更新します。登録バージョンより新しい公式安定版が公開されていることが条件です。 [cpm の公式リリース](https://github.com/kirameku26/cpm/releases)

ローカルファイルや HTTPS のバイナリを指定して更新する場合は、SHA-256 を指定します。`--version` も指定すると、次回の公式リリースとの比較に使えます。管理下の cpm 本体を削除する場合は、`cpm uninstall cpm --dry-run` で配下の CLI を確認できます。

### サイトのインストールスクリプトを使う

macOS と Linux (x86-64、arm64) の端末では、HTTPS のインストーラー URL だけで開始できます。

```sh
cpm install https://example.com/install.sh
```

Linux で隔離して実行するには、システムの Bubblewrap (`bwrap` 0.8 以降) と非特権ユーザー名前空間が必要です。Debian や Ubuntu では `sudo apt install bubblewrap` で導入できます。隔離環境を起動できない場合は、スクリプトの実行を中止します。 [Bubblewrap のドキュメント](https://github.com/containers/bubblewrap#readme)

スクリプトの内容と SHA-256 が表示されます。内容を確認して `yes` と入力すると、確認した内容を一時ホームで実行します。このモードではスクリプトからの外部通信を許可します。対応するシバンは sh または Bash です。実行後は一時ホームの `bin`、`.local/bin`、`.bun/bin`、`.deno/bin` などを調べ、単体の実行ファイルを取り込みます。複数の候補があれば取り込むファイルを選べます。URL に `--dry-run` を付けると、スクリプトを取得せずに操作予定を確認できます。

#### 対応する公式インストーラー

| ツール | コマンド | インストール内容 |
| --- | --- | --- |
| uv | `cpm install https://astral.sh/uv/install.sh` | `uv` と `uvx` を cpm の bin ディレクトリに取り込みます。公式のバージョン指定 URL にも対応します。 |
| Bun | `cpm install https://bun.sh/install` | `bun` を cpm の bin ディレクトリに取り込みます。 |
| Starship | `cpm install https://starship.rs/install.sh` | `starship` を cpm の bin ディレクトリに取り込みます。プロンプトを有効にする手順は [Starship の設定ガイド](https://starship.rs/guide/) を参照してください。 |
| Homebrew | `cpm install https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh` | Apple Silicon Mac と x86-64 または arm64 の Linux で標準の場所に導入します。sudo や macOS の開発ツールを求められることがあります。 [Homebrew の動作要件](https://docs.brew.sh/Installation) |
| Rustup | `cpm install https://sh.rustup.rs` | 既定の Rust ツールチェーンを `~/.rustup` に、コマンドを `~/.cargo/bin` に導入します。`~/.cargo/bin` を PATH に追加して使います。 |
| NVM | `cpm install https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh` | `~/.nvm` に導入します。公式の数値バージョンタグを指定できます。シェルで `nvm.sh` を読み込み、`nvm install` で Node.js のバージョンを選びます。 |

uv、Bun、Starship のスクリプトは隔離環境で実行します。取り込んだコマンドは `cpm upgrade uv`、`cpm upgrade uvx` のように名前を指定して更新できます。Homebrew、Rustup、NVM は、端末上で公式インストーラーを隔離環境の外で起動します。表示されたスクリプトと変更先を確認し、`install on host` と入力すると実行します。既存の導入がないか標準の場所、設定済みの場所、PATH を事前に調べます。Rustup と NVM はシェル設定を編集しないオプションで実行します。この3つの更新・削除には各ツールの公式手順を使ってください。

自動化する場合や出力先、チェックサムを自分で指定したい場合は、以下の明示的な指定を使います。まず `--inspect` でスクリプトの内容と SHA-256 を確認し、実行時に同じ SHA-256 を指定してください。`--inspect` にはローカルファイルも指定できます。

```sh
cpm install https://example.com/install.sh --script --inspect
cpm install https://example.com/install.sh --script --name example --sha256 "$INSTALLER_SHA256" \
  --output .local/bin/example --allow-network --dry-run
cpm install https://example.com/install.sh --script --name example --sha256 "$INSTALLER_SHA256" \
  --output .local/bin/example --allow-network --approve-script
```

URL、コマンド名、SHA-256 は確認したインストーラーの値に置き換えてください。`--output` には、一時ホームからの相対パスで生成先を指定します。既定値は `bin/<name>` で、スクリプトからはこの bin ディレクトリを `$CPM_INSTALL_DIR` で参照できます。既定のシェルは `/bin/sh` です。Bash 用には `--shell bash` を指定し、引数は `--script-arg=値` で個別に渡せます。

`--inspect` は確認用にスクリプトを取得します。`--dry-run` はダウンロードせずに操作予定を表示します。実行時は一時ホームと最小限の環境変数を使い、隔離領域の外への書き込みを制限します。スクリプトに外部通信が必要な場合は `--allow-network` を指定します。配布元が実行ファイルのチェックサムを公開している場合は `--output-sha256` で別途照合できます。`--sha256` の検証対象はスクリプトです。

cpm はスクリプトと実行ファイル両方の SHA-256 を記録し、指定された実行ファイルだけを取り込みます。一時ホームや明示したディレクトリに単体バイナリを配置できるインストーラーが対象です。macOS はシステムのサンドボックスを使います。Linux は Bubblewrap で一時ホームを分離し、システムツール、ライブラリ、公開の DNS・証明書設定を読み取り専用で渡します。スクリプトの内容確認と単体バイナリの直接インストールに Bubblewrap は不要です。

### スクリプトで導入した CLI を更新する

```sh
cpm upgrade example --dry-run
cpm upgrade example
```

名前を指定して更新すると、登録済みのスクリプトを取得して内容を表示します。`yes` と入力すると、その場で確認したスクリプトを隔離して実行します。導入時の出力先、シェル、引数、通信設定が記録されていれば再利用します。旧形式の登録ではシバンからシェルを判定し、一時領域の標準 bin ディレクトリから登録名と一致する実行ファイルを探します。出力先やシェルが特殊な場合は `--script --output <パス>` や `--script --shell bash` を指定できます。登録済み URL が固定バージョンを指す場合は `--script --source <URL>` で更新先を指定します。

自動化する場合は `cpm upgrade example --script --inspect` で内容を確認し、`cpm upgrade example --script --sha256 "$INSTALLER_SHA256" --approve-script` で実行します。実行ファイルも個別に検証する場合は `--output-sha256` を使います。取り消し、検証エラー、スクリプトの失敗、実行ファイルが同一だった場合は、既存の実行ファイルをそのまま使えます。

## 対応する管理元

| 管理元 | 照合に使う情報 |
| --- | --- |
| Homebrew | Formula のインストールレシート、および Cask のレシートに記載されたバイナリ、ラッパー、アプリバンドル。 |
| Cargo | `.crates2.json` または `.crates.toml` の実行ファイル一覧。 |
| uv | `uv-receipt.toml` のエントリーポイントとツール環境内の実行ファイル。Python 本体は uv の `EXTERNALLY-MANAGED` マーカーで判定。 |
| npm | グローバルパッケージの `bin` とリンク先。スコープ付きパッケージにも対応。 |
| pnpm | グローバルパッケージの `bin` とリンク先、または `cmd-shim-target` を持つ shim。 |
| Bun | グローバルパッケージの `bin` とリンク先。 |
| pipx | 仮想環境のレシートに記録されたアプリのパス。 |
| pip | ユーザー領域や PATH 上の bin に隣接する Python 環境の `RECORD` に記載されたパスと SHA-256。 |
| pyenv | shim と対応する実行ファイル、およびインストール済みのバージョンヘッダーと一致する CPython の標準コマンド。所有を確認できないプラグインのコマンドは `unknown`。 |
| mise | mise のパッケージ記録で照合できた本体を指す shim。確認できない shim や配置だけが一致する実行ファイルは `unknown`。 |
| asdf | shim の宣言と、インストール済みツールの `bin` にある実行ファイル。 |
| nvm | インストール先のバージョンと Node のヘッダー、および同梱された npm ランチャー。その他のグローバル npm ツールは npm 側で判定。 |
| rustup | ツールチェーンのコンポーネント一覧と、rustup 本体と同じファイルを指すプロキシ。単体の本体やプロキシの所有を確認できない場合は `unknown`。 |
| Vite+ | 有効な `vp` ランチャーへのリンクと、インストール済みのパッケージ情報。 |
| VS Code 拡張 | 拡張のマニフェストとインストール済み拡張の登録情報。登録との一致を確認できない拡張ディレクトリ内の実行ファイルは `unknown`。 |
| macOS | 既知のシステムディレクトリと、`lsbom` や `pkgutil` で取得したインストールレシート。アプリバンドルの識別子は、導入元を確認できない場合の手がかりとして扱います。 |
| APT / dpkg (Debian、Ubuntu) | dpkg のインストール済みファイル一覧。 |
| pacman (Arch Linux) | pacman のインストール済みファイル一覧。 |
| RPM (Fedora、RHEL、openSUSE) | `/usr/bin/rpm` がある場合、一般的なシステムディレクトリに対してローカルの所有権を照会。 |
| APK (Alpine Linux) | `/lib/apk/db/installed` のパッケージとファイルの記録。 |
| opkg (OpenWrt の構成) | `/usr/lib/opkg/status` のインストール済み記録と `info/*.list` のファイル一覧。 |
| pkgutils / prt-get (CRUX) | `/var/lib/pkg/db` のインストール済みパッケージとファイル一覧。 |
| Portage (Gentoo) | `/var/db/pkg/*/*/CONTENTS` のファイルとシンボリックリンクの記録。 |
| XBPS (Void Linux) | システムの `/usr/bin/xbps-query` が返すインストール済みファイルとリンクの記録。 |
| pkgtools / slackpkg (Slackware) | `/var/lib/pkgtools/packages` または `/var/log/packages` のインストール済みファイル一覧。 |
| Snap | ランチャーのリンクを、ローカルの snapd が返すインストール済みアプリや有効なエイリアスと照合。 |
| Flatpak | 実行ファイルや公開ランチャーを、システムまたはユーザー領域の有効なアプリ配置と照合。 |
| Nix | システムの `nix-store` でローカルの Nix デーモンに問い合わせ、標準の `/nix/store` の登録情報と照合。照会できない場合は、配置を手がかりとして表示。 |
| Conda 環境 | `conda-meta` のファイル記録で `bin`、`condabin` 内のコマンドや、それらへのリンクを照合。Conda、Mamba、Micromamba に共通の形式です。 |

管理情報がない場合や、古い情報しか残っていない場合があります。独自のディレクトリ構成では、対応する管理ツールの標準環境変数を指定してください。管理ツール固有の設定形式、shim、バージョンごとのディレクトリ構成には未対応のものがあります。

Linux では、`cpm scan --all` で Snap、Flatpak、Nix の所有元も確認できます。ディストリビューションのパッケージが所有する CLI も表示するには `cpm scan --include-system` を使います。個別の根拠は `cpm info <name>` で確認できます。Flatpak は `FLATPAK_SYSTEM_DIR`、`FLATPAK_USER_DIR`、`XDG_DATA_HOME` に対応します。`installations.d` で追加した Flatpak のインストール先、独自の Nix ストア、配置と照合できない手製のラッパーは検出対象外です。

対応候補の調査では [Meta Package Manager の公式一覧](https://mpm.run/managers/) を参照しています。例えば、一覧の `pkg` は FreeBSD のプロジェクトを指します。devkitPro pacman はディストリビューションの pacman と別の構成で、cpm が現在照合するのはディストリビューションのデータベースです。

## 対応環境と安全上の注意

- macOS を優先し、Linux も対象としています。cpm が管理する配布物は、実行環境に対応する arm64 または x86-64 の Mach-O、もしくは 64 ビット ELF の単体実行ファイルです。Windows は将来対応です。
- スキャンは、実行権限、パス、管理情報を読み取ります。発見した CLI、シェル関数の定義、PATH 上のパッケージマネージャーは実行しません。
- スクリプトの実行には SHA-256 の一致と明示的な承認が必要です。直接インストールはネイティブ実行ファイルを受け付けます。アプリバンドルや付属ファイル込みのインストールには対応していません。
- ダウンロードはリダイレクト先も含めて HTTPS が必要です。サイズ上限はローカルファイルも含めて 256 MiB です。チェックサムは配布元の信頼性を保証しないため、値の入手元と配布元を確認してください。
- 変更を伴うコマンドは `--dry-run` で確認できます。更新や旧版への切り替えのプレビューではリリース情報を取得する場合があります。プレビュー中は更新用ファイルの取得、実行、ファイルの変更を行いません。各コマンドは `--json` に対応し、スキャン時の警告は `issues` に含まれます。UTF-8 で表せないパスは `unix_bytes` 配列で表します。
- レジストリはロックを使ってアトミックに更新します。インストール、更新、削除が中断した場合は、保留記録と実ファイルを照合します。どちらの状態とも一致しない場合は処理を止めます。
- 更新・削除の対象は Managed レコードにある実行ファイルです。ツールが別途作成した設定やキャッシュは残ります。

アーキテクチャと実装段階は [実装計画 (英語)](docs/PLAN.md) を参照してください。

## 開発とテスト

`main` への push や手動実行で、macOS と Linux 向けのビルドが走ります。リリースを公開するには、`Cargo.toml` のバージョンと一致する `vX.Y.Z` 形式のタグを push します。バージョンが `0.1.0` ならタグは `v0.1.0` です。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

テストでは一時ディレクトリに管理情報や実行ファイルのモックを作成します。macOS の標準コマンド除外のテストでは、システムのパスを読み取り、発見したコマンドを実行しません。

ライセンスは [MIT License](LICENSE) です。
