添付の AGENT_GUARD_LOCAL_CODEX_LUNAMAX6_PACK_2026-10-07_v1.0.0.zip を展開し、00_START_HERE.md → 01_TASK_CONTRACT.md → 02_ARCHITECTURE.md → 03_CHECKPOINT_AND_RESTORE.md → 08_IMPLEMENTATION_PLAN.md を読んで、Agent Guard V1を実装してください。必要な工程で他の仕様・schema・テストを参照してください。

推奨実装モデルはGPT-6 Luna Maxです。ここではGPT-6 Lunaをreasoning effort=maxで使う構成を想定します。実際のモデルとeffortは今回の環境で確認できる範囲だけ報告し、未使用モデルを使用済みと報告しないでください。

新規のローカルアプリです。cwd、git root、適用AGENTSを確認し、既存repoの外へ新しいagent-guardディレクトリを作ってください。非空の同名dirは上書きしないでください。WindowsネイティブとPowerShellを第一対象にします。

調査・設計だけで止めず、restic adapter、独立watcher、TaskState、Recovery Pack、local UI、stdio MCP、Dots用可搬bundle export/importまで実装し、実resticの保存→故意の変更/削除→別ディレクトリ復元→hash照合とcatalog再構築を検証してください。故障実験は専用fixtureだけで行ってください。元repoへの上書き復元は禁止です。

GitButler/AFR/Kopiaを必須依存へ戻さず、独自暗号・独自chunk store・AI API要約を追加しないでください。ローカルMCPを作っただけでDotsのクラウド内ファイルを保護したと報告しないでください。実際の外部搬出と受領確認がない場合は、DOTS_EXTERNAL_PROTECTIONのみBLOCKED/NOT_EXECUTEDとし、LOCAL_V1の完成は進めてください。

既存ユーザーrepoの変更、global Codex設定の無断変更、新規クラウド、API課金、トンネル、外部公開、PR、merge、deploy、production操作は禁止です。このアプリのローカルcommitは許可します。remoteは今回未指定なのでpushしないでください。自動起動はスクリプトを用意し、明示enableされるまで永続登録しないでください。

targeted test → 必要なlint/typecheck/package検証 → ローカル起動 → 実画面確認 → 修正 → commitの順で進め、12_COMPLETION_REPORT.mdの形式で実行済み/未実施/失敗/阻害要因を分けて報告してください。アプリ未実装のschema検証やresticモックだけを完成としないでください。
