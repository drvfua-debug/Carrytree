# 正例fixture
これらはschema検証用の架空データ。実checkpointや実receiptではない。
`snapshot_id`の連続aはplaceholderであり、有効なバックアップを示さない。
manifestのhello.txt hashだけは同梱fixtureの実bytesに対応している。
path安全性・総bytes整合・UUID衝突・receiptとsnapshot実在性はJSON Schemaだけでは検証できない。実装側で意味検証すること。

`config.example.json`は実装する設定の初期値。data_dirはplaceholderで、鍵値は含まない。既存設定の上書きには使わない。
