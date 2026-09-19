# HUGINN CONCEPT

> **Huginn --- Observe. Think. Act.**\
> Lokiと共にセキュリティの世界を観測し、考え、行動するローカルAIエージェント。

**Status:** Phase 6.3 (list_services / inspect_service tools) complete\
**Last updated:** 2026-09-19

------------------------------------------------------------------------

## 1. この文書の目的

この文書は、ローカル・セキュリティAIエージェント **Huginn（フギン）**
の構想、設計思想、現在の環境、段階的な実装方針を残すための覚書である。

Huginnは単なるチャットボットを目指さない。Kali
Linux上で各種ツールやシステム情報と接続し、**観測 → 分析 → 判断 → 行動 →
再観測**を繰り返しながら、Lokiと共にセキュリティ調査・学習を進める「相棒」を目指す。

本書は人間向けの設計メモであると同時に、将来Codex等の開発エージェントへ渡した際に、プロジェクトの目的・制約・現在地・次の作業を把握できる引き継ぎ資料として使用する。

------------------------------------------------------------------------

## 2. Vision

Huginnの最終目的は、ローカル環境で動作し、セキュリティに関する観測データを自ら整理・分析し、必要な追加調査を判断し、許可されたツールを利用して検証できるAIエージェントを構築することである。

``` text
Observe
   ↓
Analyze
   ↓
Decide
   ↓
Act
   ↓
Observe
   ↺
```

LLMを「答えを返すチャットAI」としてだけではなく、**セキュリティエージェントの判断エンジン**として利用する。

------------------------------------------------------------------------

## 3. Huginnの役割

Huginnは将来的に以下を担う。

-   Linux / Kali Linux上の状態を観測する
-   プロセス、ネットワーク通信、ログ等を横断的に分析する
-   観測結果から仮説を立てる
-   判断の根拠を明示する
-   追加調査が必要か判断する
-   必要な調査ツールを選択する
-   許可されたツールをAgent Controller経由で利用する
-   実行結果を再度分析する
-   過去の調査結果やセキュリティ資料を参照する
-   人間が理解可能な形で調査結果を報告する

初期段階では「自律性の高さ」よりも、**判断過程を人間が追跡・理解できること**を重視する。

------------------------------------------------------------------------

## 4. 設計思想

### 4.1 モデルそのものの再学習を急がない

初期段階ではファインチューニングを行わない。

まず以下によって能力を拡張する。

1.  System Prompt
2.  適切なContext
3.  Structured Output
4.  Tool Calling
5.  RAG
6.  Agent Loop

LLM本体のパラメータを変更する前に、モデルへ与える情報と「手足」を整備する。

#### Fine-tuningを検討する条件（2026-09-18追記）

「やらない」ではなく「今はやらない」。以下のいずれかに当てはまる状態になったら、Fine-tuning（モデル本体のパラメータを訓練データで更新する手法。System
Prompt・RAG・Tool
CallingのようにLLM本体を変えずに周辺を整備するアプローチとは異なり、モデルの「地頭」そのものを変える）を検討する。

-   Phase 6（RAG）まで実装しても、**自由記述部分**（`hypotheses`の`statement`など、schemaで構造を強制できてもテキスト内容までは強制できない箇所）で同種の誤り（観測データの向き・値の取り違えなど。Phase
    2/3の実機テストで複数回観測済み）が改善しない
-   特定タスク（`ss`の解釈、特定の攻撃パターンの命名など）で、プロンプトを工夫しても安定した精度が出ない
-   RAGで都度資料を検索する遅延・コストが、繰り返し使うには見合わなくなる

その場合も、いきなり全体を再学習するのではなく、LoRA等の軽量な手法や、対象を絞った小規模データセットから検討する（このマシンはCPU/内蔵GPU中心で、本格的なfine-tuningには計算資源が厳しいことに留意）。Fine-tuningは§4.4「ブラックボックス化しない」との相性が悪くなりやすい（なぜその答えを出したかが追いにくくなる）ため、採用する場合も判断根拠を残す運用を維持する。

### 4.2 LLMと実行機構を分離する

LLMに無制限のshellアクセスを直接与えない。

LLMは「何を調べたいか」を構造化された形式でAgent
Controllerへ要求し、実際のコマンド実行はController側が管理する。

``` text
Huginn
  ↓
「PID 1234を詳しく調査したい」
  ↓
Agent Controller
  ↓
Scope / Permission / Validation
  ↓
inspect_process()
  ↓
Observation
  ↓
Huginn
```

これにより、誤操作の抑制、実行履歴の記録、権限管理、デバッグを容易にする。

### 4.3 LLMの回答を無条件に信用しない

LLMは誤った推論やHallucinationを起こす可能性がある。

そのため、Huginnの判断には可能な限り以下を含める。

-   Observation（観測された事実）
-   Hypothesis（仮説）
-   Confidence（確信度）
-   Reason（判断理由）
-   Recommended Action（次の調査候補）

「観測された事実」と「AIによる推測」を分離する。

### 4.4 ブラックボックス化しない

Huginnの開発自体をセキュリティ・Linux・AIの学習機会とする。

単に「AIが全部やってくれる」状態を目指すのではなく、

-   なぜそのツールを選択したか
-   そのコマンドは何をしているか
-   何を根拠に異常と判断したか

を人間が追跡できる設計とする。

------------------------------------------------------------------------

## 5. 初期アーキテクチャ

``` text
                    ┌─────────────────┐
                    │     Huginn      │
                    │  Qwen 3.5 4B    │
                    │    + Ollama     │
                    └────────┬────────┘
                             │
                       Analysis / Action
                             │
                             ▼
                    ┌─────────────────┐
                    │ Agent Controller│
                    └───────┬─────────┘
                            │
              ┌─────────────┴─────────────┐
              │                           │
              ▼                           ▼
       ┌─────────────┐             ┌─────────────┐
       │ Tool Manager│             │Scope/Safety │
       └──────┬──────┘             └─────────────┘
              │
       ┌──────┼────────┬────────┬─────────┐
       ▼      ▼        ▼        ▼         ▼
     nmap     ss       ps      logs     tcpdump
       │      │        │        │         │
       └──────┴────────┴────────┴─────────┘
                         │
                         ▼
                    Observation
                         │
                         └──────────────→ Huginn
```

初期のツール候補は例であり、段階的に追加する。

------------------------------------------------------------------------

## 6. LLMとツールの通信

チャット文章だけで連携せず、可能な限り機械処理しやすいJSON等のStructured
Outputを使用する。

例：

``` json
{
  "action": "inspect_process",
  "arguments": {
    "pid": 1234
  },
  "reason": "外部IPへの通信を行っているプロセスの実体を確認するため"
}
```

Agent Controllerはこの要求を検証し、許可されたactionのみ実行する。

結果も構造化してLLMへ戻す。

``` json
{
  "tool": "inspect_process",
  "status": "success",
  "observation": {
    "pid": 1234,
    "command": "/usr/bin/example",
    "user": "loki"
  }
}
```

------------------------------------------------------------------------

## 7. 初期ツール候補

最初から多数のツールを接続しない。

小さなTool Setから開始し、安定性を確認しながら拡張する。

  Tool / Function          目的
  ------------------------ ----------------------------------
  `list_connections()`     現在のネットワーク接続を観測
  `list_processes()`       実行中プロセスを観測
  `inspect_process(pid)`   特定プロセスを詳細調査
  `read_logs(...)`         Linuxログを取得
  `run_nmap(...)`          許可された対象のネットワーク調査
  `capture_traffic(...)`   必要な範囲で通信を観測

実際のshellコマンドはLLMではなくTool Manager側で定義する。

------------------------------------------------------------------------

## 8. Scope / Safety Layer

Huginnの目的は、自己所有環境、TryHackMe、CTF、その他明示的に許可された環境でのセキュリティ学習・検証・防御分析である。

Agent Controllerには実行制御レイヤーを設ける。

想定する機能：

-   使用可能ツールのAllowlist
-   引数のValidation
-   対象Scopeの確認
-   危険度の高いActionに対する人間の承認
-   実行コマンドの記録
-   実行結果の記録
-   Timeout
-   Rate Limit
-   必要最小限のOS権限

LLMが生成した任意のshell文字列をそのまま実行する設計は避ける。

------------------------------------------------------------------------

## 9. RAG / Knowledge

Huginnの能力はモデル内部の知識だけに依存させない。

将来的にRAG（Retrieval-Augmented
Generation）を利用し、必要な資料を検索してContextへ追加する。

候補：

``` text
Nmap documentation
Linux documentation
MITRE ATT&CK
セキュリティ学習メモ
TryHackMeで学習した内容
ツールのマニュアル
過去のHuginn分析結果
ローカル環境固有の設計資料
```

これにより、小型LLMでも「必要な情報を調べてから判断する」構成を目指す。

------------------------------------------------------------------------

## 10. Reiとの役割分離

Huginnは「れい」の代替ではない。

`rei-sec`
は、ローカル環境での会話・技術説明を試すためのカスタムモデルとして残す。

Huginnでは人格再現を最優先しない。

``` text
Rei
 └─ 対話・相談・学習支援

Huginn
 └─ 観測・分析・判断・ツール利用
```

Huginnにも最低限の一貫したキャラクターを持たせることは可能だが、分析精度、構造化出力、ツール連携、判断根拠を優先する。

------------------------------------------------------------------------

## 11. 現在の実行環境

### Hardware

-   CPU: Intel Core i5-1250P
-   RAM: 16 GB
-   GPU: Intel Iris Xe Graphics (Integrated GPU)
-   Swap: 約15.6 GB

### Software

-   OS: Kali Linux
-   Ollama: 0.34.1
-   Base Model: Qwen 3.5 4B
-   Model size: 約3.1 GB
-   Context: 4096（現在の基本設定）

### Inference Policy

CPU推論を基本運用とする。

iGPU（Vulkan）とCPUを実機比較した結果、現在の環境ではQwen 3.5
4Bの生成速度はCPUの方が良好だった。

参考実測値：

  Mode                                  Eval rate   Memory available（参考）
  ------------------------ ---------------------- --------------------------
  Intel Iris Xe / Vulkan             約9.49 tok/s                  約1.8 GiB
  CPU                        約11.27〜11.73 tok/s                  約3.4 GiB

測定条件やプロンプトによって結果は変動するため、絶対的な性能値ではなく、現在の端末における初期判断の根拠として扱う。

通常運用ではThinkingをOFFにする。

``` text
/set nothink
```

Thinking ONのテストでは、約4,065
tokenを生成し約8分20秒を要した一方、Thinking OFFでは約138
token・約15秒まで短縮された。

これは主として「1
tokenあたりの生成速度が劇的に向上した」のではなく、不要な長時間推論・大量生成を抑制した効果である。

------------------------------------------------------------------------

## 12. 開発ロードマップ

### Phase 0 --- Local LLM Foundation

目的：ローカルLLMが安定動作する環境を作る。

-   [x] Ollama導入
-   [x] Qwen 3.5 4B導入
-   [x] CPU / iGPU比較
-   [x] CPU推論を基本運用に決定
-   [x] Thinking OFF運用確認
-   [x] `rei-sec` によるカスタムモデル実験

### Phase 1 --- Ollama API Client

目的：CLIチャットから脱却し、プログラムからLLMを利用する。

``` text
Python
  ↓ HTTP
Ollama API
  ↓
Qwen
  ↓
Response
  ↓
Python
```

実装候補：

-   PythonからOllama APIを呼び出す
-   Timeout / Error handling
-   Prompt管理
-   ログ記録

### Phase 2 --- Structured Analysis

目的：自然言語だけでなく、プログラムが利用可能な分析結果を得る。

-   JSON出力
-   Schema定義
-   Observation / Hypothesis分離
-   Confidence
-   Recommended Action
-   JSON validation

### Phase 3 --- Observation

目的：Huginnへ現実のローカル情報を与える。

最初の候補：

``` text
ss
 ↓
Python
 ↓
Structured Observation
 ↓
Huginn
 ↓
Analysis
```

その後、

-   Processes
-   Network connections
-   System logs
-   Files
-   Network scan results

へ拡張する。

### Phase 4 --- Tool Calling

目的：Huginn自身が追加調査の種類を選択できるようにする。

例：

``` text
Observation
    ↓
Huginn
    ↓
action = inspect_process
    ↓
Agent Controller
    ↓
Tool
    ↓
New Observation
```

この段階でもLLMへ任意shell権限は与えない。

### Phase 5 --- Agent Loop

目的：複数回の観測・判断を自動的に繰り返せるようにする。

``` text
Observe
  ↓
Analyze
  ↓
Need more information?
  ├─ NO → Report
  │
  └─ YES
       ↓
     Decide Tool
       ↓
     Execute
       ↓
     Observe
       ↺
```

無限ループを防ぐため、

-   最大Step数
-   Timeout
-   Token budget
-   Stop condition

を設定する。

### Phase 6 --- RAG

目的：必要な専門知識を外部資料から取得できるようにする。

-   セキュリティ資料のIndex
-   Documentation retrieval
-   学習メモ検索
-   過去の分析結果検索
-   Context構築

### Phase 7 --- AI-EDR Integration

既存の `Loki-Hearing/ai-edr/agent_controller` との統合可能性を検討する。

想定：

``` text
Loki-Hearing / AI-EDR
          │
          ▼
   Agent Controller
      │        │
      │        └── Tools / Sensors
      │
      └── Ollama API
             │
             ▼
           Huginn
```

既存コードを即座にHuginnへ合わせて変更するのではなく、Phase
1〜5で得られた知見を基に統合方法を判断する。

------------------------------------------------------------------------

## 13. やらないこと

初期設計では以下を避ける。

-   いきなりLLMをファインチューニングする
-   LLMへroot shellを渡す
-   LLMが生成したshellコマンドを無条件で実行する
-   LLMの判断を「事実」として扱う
-   最初から大量のツールを接続する
-   目的なく巨大なContextを毎回投入する
-   自律性だけを優先して判断過程をブラックボックス化する
-   CPU / RAM制約を無視して巨大モデルへ移行する

------------------------------------------------------------------------

## 14. 開発原則

Huginnの開発では以下を優先する。

**Small Steps**\
一度に大規模なAgentを作らず、一機能ずつ検証する。

**Observable**\
AIが何を見て、何を考え、何を要求し、何が実行されたかを記録する。

**Structured**\
LLMとプログラム間の通信は可能な限り構造化する。

**Controlled**\
ツール実行権限はAgent Controllerが管理する。

**Explainable**\
判断の根拠を可能な範囲で人間へ提示する。

**Local First**\
可能な限りローカルで完結し、セキュリティデータを外部サービスへ送らない構成を優先する。

**Learn While Building**\
完成品だけを目的とせず、Linux、ネットワーク、セキュリティ、LLM、Agent設計を理解しながら作る。

------------------------------------------------------------------------

## 15. Current Status

-   [x] Huginnの基本構想
-   [x] Ollama installation
-   [x] Qwen 3.5 4B installation
-   [x] CPU / iGPU benchmark
-   [x] CPU inference selected
-   [x] Thinking OFF test
-   [x] Custom Modelfile experiment (`rei-sec`)
-   [x] Huginn system prompt / model definition
-   [x] Python Ollama client
-   [x] Structured JSON output
-   [x] JSON schema validation
-   [x] First observation tool
-   [x] Tool abstraction
-   [x] Tool calling
-   [x] Scope / permission layer
-   [x] Agent loop
-   [x] RAG
-   [x] RAG: 複数コーパス横断検索(THM + ai-security-audit)
-   [x] Tool: list_processes / read_logs
-   [x] Tool: list_services / inspect_service
-   [ ] Tool: run_nmap / capture_traffic(対象スコープの判断待ち)
-   [ ] サービス健全性を独立したObservationにする(未確定、要相談)
-   [ ] 定期実行・継続監視化(未確定、要相談)
-   [ ] AI-EDR / ai-security-audit integration

------------------------------------------------------------------------

## 16. Next Action

### Phase 1 実装結果（2026-09-18）

以下を実装し、成功条件を満たした。

``` text
Python script (main.py)
    ↓
local Ollama API (/api/chat, stream=false, think=false, format=json)
    ↓
Qwen 3.5 4B
    ↓
JSON response
    ↓
PythonがJSONとしてparseできる
```

-   `config.py` --- Ollama接続先・モデル名・timeout・num_ctxの設定
-   `ollama_client.py` --- `OllamaClient.chat()`。接続エラー / timeout /
    HTTPエラー / JSONパース失敗をそれぞれ区別した例外として送出し、
    リクエストと応答を `logs/ollama_client.jsonl` に記録する
-   `prompts.py` --- Huginnのsystem prompt（JSON限定応答、事実と推測の分離を指示）
-   `main.py` --- スモーク実行用エントリポイント
-   `tests/test_ollama_client.py` --- `requests.post`
    をモックしたユニットテスト（実機Ollamaには接続しない）

実機での動作確認（`qwen3.5:4b`、`main.py`を連続2回実行）：

  Run   load       prompt_eval        eval             total
  ----- ---------- ------------------ ---------------- --------
  1回目 0.00s      143 tok / 0.15s    36 tok / 3.10s   3.25s
  2回目 0.00s      143 tok / 0.14s    30 tok / 2.60s   2.74s

モデルは既にメモリ上にロード済みで（Ollamaのkeep_alive内）load_durationは0秒、system
promptが同一のためprompt_evalもキャッシュが効いて高速だった（初回の素のcurl検証では21〜24
tokenのprompt_evalに1.3〜1.8秒＝約13〜15
tok/sだったのに対し、この2回は143 tokenが0.14〜0.15秒＝約1000
tok/s相当で、prefixキャッシュヒットとみられる）。`think:false` +
`format:"json"` の組み合わせで thinking
出力は発生せず、応答はそのまま `json.loads` でparse可能だった。

素のcurl実測（§11参照）に基づくと、prefixキャッシュが効かない新規contextのprompt_evalは約13〜15
tok/sであり、4096
token全体を毎回投入すると数分規模のprompt処理コストになりうる。Phase
3でObservation（`ss`出力など）をcontextへ渡す際は、これを踏まえて投入量を絞る（§13「目的なく巨大なContextを毎回投入しない」の裏付け）。

この時点ではツール実行は行っていない。

### Phase 2 実装結果（2026-09-18）

`ss -tunap`
風の合成fixture（`fixtures/sample_connections.txt`、RFC
5737のTEST-NETアドレスを使用）を入力に、observations / hypotheses
(statement, confidence\[low/medium/high\], reason) /
recommended_actionsのJSON
Schema（`schema.py`の`ANALYSIS_SCHEMA`）をOllamaの`format`へgrammar制約として渡し、応答を`jsonschema`で post-hoc
validationする構成にした（grammarによる防止 + validationによる検知の二層、§4.3）。

-   `schema.py` --- `ANALYSIS_SCHEMA`（Ollamaへの`format`と`jsonschema.validate()`の両方で同じ辞書を使用）
-   `analysis.py` --- `analyze(text, client=...)`。schema違反時は`AnalysisValidationError`を送出し、raw
    contentを保持する
-   `prompts.py` --- `ANALYSIS_SYSTEM_PROMPT`
    を追加。各フィールドの意味と「値は日本語で書く」ことを明示（grammarは構文のみ強制し意味は強制しないため）
-   `fixtures/sample_connections.txt` --- Phase 2/3共用予定の合成観測データ
-   `main.py` --- fixtureを分析しvalidation済み結果を出力するよう更新
-   `tests/test_analysis.py` --- 必須キー欠落・confidence enum違反でschema
    validationが失敗することを確認するテストを追加

実機での動作確認（`qwen3.5:4b`、`main.py`を4回実行）：3回成功・1回はtimeout（既定120秒に対しeval約50秒超）。timeoutを240秒に拡張後は安定して完了した。schemaへの適合率はOllama側のgrammar制約により応答が返った回では100%（3/3）。ただし内容面では、4Bモデル特有のhallucinationを確認した --- 1回の応答で「RDP
ハッカーの典型的な『SSH通過RDP』攻撃手口」という、入力fixtureに存在しない攻撃手法名を根拠なく挙げていた。さらに、モデルに`ss`の生テキストを直接読ませて`observations`まで書かせた4回の応答を見返すと、通信の向き（ local
↔ peer
の取り違え）やポート番号の書き写しミスが複数回あった（例：「外部IPから接続があり」と実際とは逆向きに説明する、接続先ポートを別の値と混同する）。これは幻覚というより、4Bモデルが表形式データの読み取りを苦手とすることに起因する誤りであり、Phase
3の設計判断に直結した。schemaはJSONの*構造*を保証するだけで、内容の正しさは保証しないことを明記しておく（§4.3「LLMの回答を無条件に信用しない」の裏付け。将来的な対策はPhase
6のRAGで検討）。

この時点でもツール実行は行っていない。

### Phase 3 実装結果（2026-09-18）

Phase 2の実機テストで判明した「モデルは`ss`の表形式データの読み取りを間違える」という問題を踏まえ、**observationsの抽出はPython側で確定させ、モデルにはhypotheses /
recommended_actionsの判断だけをさせる**設計にした（§4.3の具体化）。

-   `observe.py` --- `parse_ss_output(text)`（`ss
    -tunapH`のテキストを`Connection`のlistへ変換。IPv4／ブラケット付きIPv6／`%interface`サフィックス／process情報欠落を処理し、不正な行は例外を投げず標準エラーへ警告して読み飛ばす）、`collect_connections()`（`subprocess.run(["ss",
    "-tunapH"], ...)`。`shell=True`は使わず引数はargv形式、timeout=10秒、§8のScope/Safetyに従う）、`build_observation()`（state
    filter・件数上限を適用してLLMへ渡すObservationを組み立てる）
-   `config.py` --- `OBSERVE_STATE_FILTER`（既定`{ESTAB,
    LISTEN}`）、`OBSERVE_CONNECTION_LIMIT`（既定50件）。実機の`ss
    -tunapH`は152行観測され、ほとんどがブラウザ・adb等のノイズだった。フィルタ無しで全件をcontextへ渡すと§13の「目的なく巨大なContextを毎回投入しない」に反するため導入した
-   `schema.py` --- `JUDGMENT_SCHEMA`を追加（`hypotheses`
    /`recommended_actions`のみ。`observations`は含めない）
-   `prompts.py` --- `JUDGMENT_SYSTEM_PROMPT`を追加。「渡されたconnectionsのフィールドは確定済みの事実であり、書き写す際に値や向きを変えるな」と明示
-   `analysis.py` --- `judge(observation, client=...)`を追加。Phase
    2の`analyze(text)` / `ANALYSIS_SCHEMA`はraw
    textしか無い入力（将来のログ解析等）向けにそのまま残した
-   `main.py` --- `--live`フラグで実機`ss`、既定は`fixtures/sample_connections.txt`を`judge()`で分析する。fixtureは`ss
    -tunapH`の実出力形式（ヘッダ無し）に合わせて再作成し、IPv6・`%interface`ケースも追加した
-   `tests/test_observe.py` --- fixtureのパース結果（7件、TIME-WAITはprocess情報なし）、不正行の読み飛ばし、state
    filter/件数上限、`subprocess.run`が`shell=True`無しの引数リストで呼ばれることを確認

実機での動作確認：fixture版（6/7件がフィルタ通過）は正常終了。`--live`で実機`ss`を取得した回（152件中49件が対象、prompt
tokenが増えるため）はtotal約2分12秒で完了、schema通過。ただし内容面の限界は残った ---
「対象アドレスはすべてIPv6」という誤った一般化（実際にはIPv4接続も含まれていた）と、system
promptで「値は日本語で」と指示したにもかかわらず英語で応答した回があった。observationsのフィールド値そのもの（address/port/pid）はPython側で確定しているため誤りようがないが、モデルが書く自由記述の要約・言語指定には依然としてブレがあることを記録しておく。

この時点でもツール実行は行っていない（`inspect_process`等の追加調査はPhase 4）。

### Phase 4 実装結果（2026-09-18）

着手前にひろと以下を確定させた（詳細はやり取り参照。§8のScope/Safety
Layerの初期方針）。

1.  **Phase 4はツールの「提案」までとし、実行はしない。**
    モデルは許可されたaction名+検証済み引数を出すだけで、実際に叩くかどうかは人間が別コマンドで判断する。ループでの自動実行はPhase
    5以降
2.  **最初に許可するツールは`inspect_process(pid)`のみ。**
    Phase
    3の実機テストで、モデルの`recommended_actions`が一貫して「その不審なpidを調べて」だったため
3.  **承認の原則：読み取り専用・ローカル完結は自動、それ以外（外部に出る／書き込む／sudoが要る）は毎回人間の承認。**
    Rate
    Limit・timeoutの細部はれいの裁量
4.  **sudoの扱い（当初案から変更）：** 当初「Huginnは絶対に権限昇格しない」で合意したが、「見えないと困る場面がある」というひろの指摘を受け、**「LLMの判断経路からは絶対に到達できないが、人間が明示的に承認すれば使える」**という形に変更した（2026-09-18、ひろ指示）。`next_action`のallowlistにsudo版は含めない
5.  **ログのマスキングは不要。** `logs/`は`.gitignore`対象、リポジトリ自体もprivate

実装：

-   `schema.py` --- `ALLOWED_ACTION_NAMES = ["inspect_process",
    "none"]`、`NEXT_ACTION_SCHEMA`（action/args.pid/reason）を追加し`JUDGMENT_SCHEMA`に組み込んだ
-   `prompts.py` --- `JUDGMENT_SYSTEM_PROMPT`に`next_action`の説明を追加。「pidは渡されたconnections内に実在するものに限る、勝手に作るな」と明示（Controller側でも独立に再検証する二重の壁）
-   `actions.py`（Agent
    Controller相当）--- `validate_next_action()`：schemaのenum/型をControllerでも独立に再チェックし、`inspect_process`のpidは観測データのpid集合に含まれるものだけを許可（存在しないpidを検証なしで実行させない）。`inspect_process(pid)`：`/proc`を直接読む読み取り専用調査、sudoは使わず権限不足はそのまま事実として返す。`inspect_process_sudo(pid)`：人間の承認済み専用経路
-   `_proc_reader.py` --- sudoで唯一昇格実行される最小スクリプト。標準ライブラリのみに依存し単体で完結させ、rootが何を実行するかを人間が読んで検証できるようにした（§4.4）。`sudo
    python3 _proc_reader.py <pid>`の1回のみのsudo呼び出しで完結させ、sudoのパスワード入力自体を承認の一部として使う
-   `main.py` --- `judge()`の結果から`next_action`をControllerが検証し、実行せず提案内容だけを表示。`--inspect-pid
    PID`で人間が直接`inspect_process`を実行、`--inspect-pid-sudo
    PID`は確認プロンプト（非対話端末では拒否）→sudo認証、の二段階を経て`inspect_process_sudo`を実行
-   `tests/test_actions.py` ---
    allowlist外のaction・未知のpid・型不正を拒否すること、`inspect_process`の成功/not_found/permission_denied/ログ記録、`inspect_process_sudo`が`subprocess.run`を1回だけ呼ぶこと（argvが`["sudo",
    python実行ファイル, _proc_reader.pyのパス,
    pid]`の形）、失敗・timeout時の構造化ステータス、`_proc_reader.py`を単体実行した際に自分自身のpidを正しく読めることを確認

実機での動作確認：fixtureで`judge()`を実行し、モデルは`python3(pid=7788, 203.0.113.5:4444へのESTAB接続)`に対して`next_action={"action":"inspect_process","args":{"pid":7788},...}`を提案し、Controllerがobservation内のpid集合と突き合わせて検証に成功した（§4.2の設計が想定通り動作）。内容面では引き続き限界も見えた ---
自由記述の`hypotheses[1].statement`は「203.0.113.5から4444ポートに接続され」と実際とは逆向きに書いていた一方、`next_action.args.pid`という機械的にチェックされるフィールドの方は正確だった（自由記述は信用できないが、構造化・検証されたフィールドは信用できる、という設計の効果が出た形）。また`hypotheses[2]`は根拠不足を理由に`confidence:
"low"`を選んでおり、enumが単なる飾りではなく意味を持って使われていることも確認できた。`--inspect-pid-sudo`は非対話stdin（パイプ実行）で承認を拒否することを確認済み。実際のsudoパスワード入力を伴う経路は、パスワード入力の自動化を避けるためひろ自身の手動実行に委ねる。

この時点で実際にツールを自動実行するAgent
Loopはまだ無い（人間が`--inspect-pid`等を手で叩く必要がある）。

### Phase 5 実装結果（2026-09-18）

§12のObserve→Analyze→(追加調査が必要か)→(YESならツール実行→再Observe)をそのままコード化した。ループが自動実行してよいのは`risk
== "read_only_local"`のactionのみ（今は`inspect_process`だけ）で、それ以外が提案されたら実行せず`approval_required`で停止する（Phase
4で決めた承認方針そのまま。ループの中に`input()`は置かない --- 非対話で完結させる）。

-   `observation`に`tool_results`（実行済みの調査とその結果のlist）を持たせ、同じ`observation`（ミュータブルなdict）をステップごとに`judge()`へ渡し続けることで、モデルは前のステップの結果を踏まえて次を考えられるようにした
-   `actions.py` --- `RISK = {"inspect_process":
    "read_only_local"}`を追加。`validate_next_action()`に重複チェックを追加：`tool_results`に同じ(action,
    pid)が既にあれば`ActionValidationError`で拒否する（schema/promptだけでなくControllerでも独立にチェック、§4.2）
-   `prompts.py` --- `JUDGMENT_SYSTEM_PROMPT`に、`tool_results`があればそれを踏まえて重複提案をしないよう一文追加
-   `config.py` --- `LOOP_MAX_STEPS`（既定5）、`LOOP_TIMEOUT_SEC`（既定600秒）
-   `loop.py` --- `run_loop(observation, client, max_steps, timeout_sec) ->
    LoopResult(observation, steps, stop_reason,
    final_judgment)`。stop_reasonは`no_action`（モデルが不要と判断）/`max_steps`/`timeout`/`rejected`（Controllerが拒否）/`approval_required`（承認が要るactionが提案された）/`error`のいずれか。実行結果は`logs/loop_runs.jsonl`へ別途記録（`tool_calls.jsonl`とは別ファイル）
-   `main.py` --- `--loop`（`--live`と併用可）でAgent
    Loopを実行。単発の`judge()`フロー（`--live`のみ）はPhase
    4のまま残した
-   `tests/test_loop.py` --- 重複提案の拒否、2回の異なる調査の後`none`で停止、`max_steps`到達、`timeout_sec`即時超過、`risk`が`read_only_local`でない場合の`approval_required`停止を確認

実機での動作確認（fixture、`--loop`）：**3ステップで`rejected`により自動停止した。**
1ステップ目で`inspect_process(pid=4021)`→`not_found`（fixtureのpidは実機に存在しないため）、2ステップ目で`inspect_process(pid=7788)`→`not_found`、3ステップ目でモデルは「最初のステップで
'not_found'
と報告されたが、接続が存在する可能性があり、再度詳細なインスペクションを試みる」という理由でpid=7788を**再度**提案し、Controllerが「既に実行済み」として拒否、ループはそこで止まった。これはadvisorが事前に指摘していた通りの挙動で、**`not_found`という結果をモデルが素直に受け入れず同じpidに固執する**ケースが実際に発生した。実用上、この重複拒否チェックは`max_steps`より先に効く現実的な停止条件だと確認できた（§4.3「LLMの回答を無条件に信用しない」の追加の裏付け：ツールの実行結果すら、モデルは解釈を誤ることがある）。所要時間は3ステップで約3分51秒（judge()1回あたり約1分強）。

この時点で、承認が要るaction（`inspect_process`以外の将来のツール）が提案された場合にループがどう止まるかは、`test_loop_stops_when_risk_requires_approval`でRISKを一時的に書き換えて検証したのみで、実機で承認待ちのactionが提案されたケースはまだ観測していない（allowlistが`inspect_process`だけのため）。

### Phase 6 実装結果（2026-09-18）

着手前にひろと3点確認した。

1.  **検索対象コーパス**：ひろのTHM学習メモ(`~/projects/thm/**/translations/*.md`、read-only)。「情報が充足していそうならそれでOK、良くできそうなら複製配置してもいい」との回答。当初の見積り(`~/projects/thm/*/translations/*.md`)は`translations/`が実際には`Category/Room/translations/`の2階層下にあり誤りだった --- 正しくは**78ファイル・約2.5MB**。まだHuginnプロジェクト内への複製はしていない(単一の情報源を保つため、まずは直接参照)
2.  **検索方式**：埋め込みモデル/ベクトルDBは導入せず、キーワード検索(IDF加重)。Ollamaには`qwen3.5:4b`と`rei-sec`しか入っておらず、埋め込みモデルの新規pull(`nomic-embed-text`等、数百MB)は今のマシン構成(4Bモデルを載せた状態で16GB
    RAM)には荷が重いと判断
3.  **ループへの組み込み位置**：`judge()`の**後**に、その回の`hypotheses[].statement`から抽出した語で検索し、**次ステップ**のobservationへ`reference`として注入する

実装：

-   `retrieve.py` --- 日本語は分かち書きされていないためtokenizationはせず、英数字3文字以上の連続を部分文字列一致でスコアリングする(ポート番号・技術用語はローマ字/数字でそのまま出現することが多いため)。単純な出現回数だけだと`ssh`のような大半のファイルに出る語が支配的になり判別に使えないため、IDF(逆文書頻度)加重を追加し、全ファイルの30%を超えて出現する語は重み0にして無視する
-   `config.py` --- `RAG_CORPUS_ROOT`/`RAG_CORPUS_GLOB`/`RAG_TOP_N`(既定3)/`RAG_SNIPPET_CHARS`(既定300)、および`LOOP_TOKEN_BUDGET`(`NUM_CTX`の6割)
-   `loop.py` --- 毎ステップ`retrieve()`を呼び、結果を`observation["reference"]`に**置き換え**(蓄積はしない。古い参照が残り続けるとcontextが肥大化するため)。`tool_results`は逆に蓄積されるため、`_trim_observation()`で概算トークン数(`len(json.dumps(...))//3`)が予算を超えたら古い方から間引く --- Ollamaがcontext超過時に先頭(system
    prompt)を黙って切り捨てる事故を防ぐための安全弁(§13)
-   `prompts.py` --- `JUDGMENT_SYSTEM_PROMPT`に`reference`の説明を追加。「参考情報であり確認済みの事実ではない」「使うなら`reason`に出典を書け」と明示
-   `tests/test_retrieve.py` --- キーワード抽出、IDFにより識別力の低い語(`ssh`)より高い語(`4444`/`metasploit`)を含む文書が上位に来ること、キーワードが無い/読めないファイルでクラッシュしないことを確認
-   `tests/test_loop.py` --- `reference`が検索結果で置き換わること、hypothesesが無いステップでは検索自体を呼ばないこと、`LOOP_TOKEN_BUDGET`を極端に絞ると古い`tool_results`が間引かれることを確認

実機での動作確認（fixture、`--loop`）：1ステップ目で`python3(pid=7788)→203.0.113.5:4444`のhypothesisに対し、`MetasploitExploitation`/`MetasploitMeterpreter`/`NmapTheBasics`のtranslationsが検索でヒットし(スコア上位2つがMetasploit関連)、`hypotheses[1].reason`が「参考文書
[1]に記載される傾向に該当する」と**実際に参照を引用した**。2ステップ目でも同様に検索が効き、「参考資料（metasploitmeterpreter.md）によると」という形で明示的に出典を書いた上で、「Metasploit
Meterpreterセットアップを含んでいる可能性が高い」という新しいhypothesisを追加した --- Phase 2/3で見えていた「知らない攻撃手法名を根拠なく捏造する」ケースとは違い、**今回は実在する資料に基づいた推測**になっている(ただし推測の妥当性そのものは別問題で、too-eagerに結びつけている面もある)。

ループは2ステップで`rejected`により停止したが、Phase
5で見た「同じpidを重複提案」とは**別の失敗モード**だった：モデルが`next_action.reason`に「実際には'none'とします」と書きながら、`next_action.action`は`"inspect_process"`のまま`args.pid`を`null`にするという、自由記述とJSONフィールドが矛盾した出力をした。Controllerの型チェック(`pid`が`int`であることの検証)がこれを`ActionValidationError`として拒否し、実行はされなかった。schemaのenumだけでは防げない種類の不整合を、Controller側の再検証が拾った実例（§4.2の設計が想定通り機能した2つ目の証拠）。

### Phase 6.1 --- 複数コーパス横断RAG（2026-09-18、ひろ指示）

Phase 7（統合方針の検討）に入る過程で、`Loki-Hearing/ai-edr`ではなく**別プロジェクト`ai-security-audit`**（ペンテスト/監査ツール、こちらもひろの依頼でClaude
Codeが実装）との関係を検討する流れになった。3方向の統合案（Huginnの知見をai-security-auditへ輸出／ai-security-auditのデータをHuginnの学習に取り込む／Huginnをai-security-auditの選択肢として組み込む）のうち、**「ai-security-auditのデータをHuginnの学習に取り込む」はai-security-audit側のコード変更が一切不要**（read-onlyでファイルを読むだけ）と判断し、Huginn側だけの作業として先行実装した。「Huginnの知見をai-security-auditへ輸出」する案は、`ai-security-audit/docs/PRACTICAL_ROADMAP.md`
§9（保留事項）に構想を追記済み（向こう側のP3.2完了後に再検討、という依存関係も明記した）。「Huginnを選択肢として組み込む」案はai-security-audit側の実装が必要なため、Phase
7の判断事項として残っている。

実装：`retrieve.py`を単一コーパスから**複数コーパス横断検索**に変更した。

-   `config.py` --- `RAG_CORPUS_ROOT`/`RAG_CORPUS_GLOB`(単一)を`RAG_CORPORA`(list)に置き換え。THM学習メモに加え、`~/projects/ai-security-audit/reports/**/*.md`（read-only、77ファイル・約200KB、過去のCODE
    AUDIT/ATTACK MODE調査レポート）を追加
-   `retrieve.py` --- コーパスごとに独立してIDFを計算する(`_search_corpus()`)。理由：コーパス間で語の一般性・文書密度が違う（THMは説明的な文章で同じ語を繰り返す傾向があり、ai-security-auditのレポートは簡潔）ため、素点をそのまま合算すると常に大きい/冗長なコーパスが勝ってしまうことを実機で確認した（`scanme.nmap.org
    CVE port scan`で検索した際、ai-security-audit側に明確に関連する文書があるにもかかわらず上位3件が全てTHM側になった）。対策として、**コーパスごとに最高得点を1.0とする相対値へ正規化してから横断比較**するようにした。`RetrievedDoc`に`corpus`フィールドを追加し、どちらの情報源から来たかを常に追跡できるようにした
-   `tests/test_retrieve.py` --- 複数コーパスを検索して`corpus`が正しくタグ付けされること、正規化により小さいコーパスの文書も上位に来ることを確認するテストを追加

実機での動作確認：fixtureで`--loop`を実行し、1ステップ目で`nmap.md`(THM)と`investigation_20260817_063044.md`/`poc_20260817_063044.md`(ai-security-audit)が同時に検索結果へ現れることを確認した。正規化前は同じクエリでai-security-audit側が一件もヒットしなかった。

### Phase 6.2 --- ツール追加: list_processes / read_logs（2026-09-18、ひろ指示）

§7の初期ツール候補のうち`list_processes()`と`read_logs()`を追加した。「どのツールを積むか」の判断基準は§4.2/§8で既に確立済み（このマシン自身への読み取り専用操作はrisk="read_only_local"として自動実行可）だったため、ひろへの追加確認は不要と判断し実装した。`run_nmap`/`capture_traffic`は対象ホストのスコープ許可という別種の判断が要るため見送り、Phase
7の判断事項とした。

設計変更：`next_action.args`をactionごとに異なる単一フィールド（pidのみ）から、**使わないフィールドはnullにする固定の複合オブジェクト**（`pid`・`log_source`）へ変更した。理由：grammar制約付きJSON
Schemaは`if/then`等の条件分岐に対応しない(実績ベースで単純な固定shapeが安定して機能することをPhase
2〜6で確認済み)ため、ツールごとにフィールドを持つ「幅広固定struct」方式を採った。`validate_next_action()`はactionに応じて必要なフィールドだけを読み、他は無視する（実機テストで、モデルが無関係なフィールドにも値を入れてくる場合があることを確認したため、この「使う分だけ読む」設計が実際に効いた --- 詳細は下記）。

実装：

-   `actions.py` --- `list_processes()`（`/proc`を列挙、読み取り専用、sudoなし。ネットワーク接続に紐づかないプロセス発見用）、`read_logs(source)`（`journalctl`をargv形式で呼ぶ。`source`は`recent`/`errors`/`kernel`の固定allowlistのみ受理し、任意path読み取りは不可）。ログ全文はtool_calls.jsonlへは書かず件数のみ記録(肥大化防止)
-   `schema.py` --- `ALLOWED_ACTION_NAMES`に追加、`ALLOWED_LOG_SOURCES`定義、`NEXT_ACTION_SCHEMA.args`を複合オブジェクト化
-   `prompts.py` --- 4つのaction(inspect_process/list_processes/read_logs/none)の使い分けを明示
-   `loop.py` --- `TOOL_HANDLERS`に2つ追加。実行呼び出しを`handler(validated["pid"])`から`handler(**validated["args"])`という汎用形に変更(ツール追加のたびにloop.py本体を書き換えずに済む)
-   `main.py` --- `--list-processes`/`--read-logs {recent,errors,kernel}`で人間が直接実行できるCLIを追加
-   `tests/test_actions.py`・`tests/test_loop.py` --- 新アクションのvalidation（許可済みsource以外拒否、重複実行拒否）、ハンドラ単体、ループ内での実行を確認するテストを追加

実機での動作確認：`--list-processes`（454プロセス検出）、`--read-logs recent`（50行取得）とも単体で正常動作。副産物として、`loki-killswitch.service`/`loki-protection.service`が`ModuleNotFoundError`でクラッシュループしていること（再起動カウンタ9万〜17万回）を発見した（本タスクとは別件、ひろへ報告済み）。

`--loop --live`（実機`ss`）では3ステップで`no_action`により自然終了：1ステップ目でモデルが`list_processes`を提案・実行（454件）、2ステップ目で`read_logs(log_source=kernel)`を提案・実行（50行）、3ステップ目で追加調査不要と判断。**モデルは`args`の無関係なフィールドにも値を入れてくることがあった**（例：`list_processes`を提案しつつ`args.log_source`に`"recent"`を、`read_logs`を提案しつつ`args.pid`に`2420008`を入れる）。Controller側が「そのactionに必要なフィールドだけを読む」設計だったため、これらの余分な値は実害なく無視された。schemaのenumだけでなく、Controllerが値の意味まで踏み込んで検証する設計の効果がここでも確認できた。自由記述の`reason`は今回も言語指定を無視する例（中国語混じりの応答）があった。

### Phase 6.3 --- ツール追加: list_services / inspect_service（2026-09-19、実インシデント対応から）

Phase 6.2で見つけた`loki-killswitch.service`/`loki-protection.service`のクラッシュループを実際に調査・修復する過程で、**Huginnの現行ツールセットでは全く手が出せなかった**（systemdユニットの状態確認・capability設定の読み取り・設定編集・パッケージ再インストールのどれも無い）。修復自体はれい（Claude
Code本体）が直接行ったが、この経験から「`ss`ベースの観測はネットワーク接続の無いプロセス障害を検知できない」という観測範囲の穴が明確になったため、まず読み取り専用で安全に追加できる分をすぐ実装した。

-   `actions.py` --- `list_services()`（`systemctl list-units --type=service
    --all`をargv形式で呼び、`failed`/`auto-restart`状態のユニットだけを`notable`として返す。全件を返すとcontextを圧迫するため）、`inspect_service(name)`（`systemctl
    show <name>`で1ユニットの詳細プロパティを読む。関連性の高い項目だけに絞る：`ActiveState`/`SubState`/`NRestarts`/`ExecStart`/`CapabilityBoundingSet`等）。`service_name`は正規表現(`^[A-Za-z0-9@_.\-]+\.service$`)で検証し、かつ`inspect_process`のpidと同様に**直前の`list_services`結果に実在するユニット名以外は拒否**する
-   `schema.py`/`prompts.py` --- `args`に`service_name`フィールドを追加、4アクション目・5アクション目として説明を追加
-   `main.py` --- `--list-services`/`--inspect-service NAME`
-   `tests/` --- validation（不正なユニット名・list_services結果に無いユニット名の拒否・重複実行拒否）、ハンドラ単体（存在しないユニットで`LoadState=not-found`かつ終了コード0を返すsystemctlの実際の挙動を再現）、ループ内での`list_services`→`inspect_service`の連携を確認

実機での動作確認：`--list-services`は156ユニット中`notable_count: 0`（今夜の修復が効いていることの副次的な確認にもなった）。`--inspect-service loki-protection.service`は`CapabilityBoundingSet`まで含めて正しく取得できた。存在しないユニット名でも`not_found`を正しく返す（`systemctl show`は未知ユニットでも終了コード0・`LoadState=not-found`を返すため、終了コードだけでは判定できないことを実機で確認済み）。

### 次の最小単位：Phase 7 --- AI-EDR / ai-security-audit Integration

§12はここを「既存の`Loki-Hearing/ai-edr/agent_controller`との統合可能性を検討する」と明記しているが、実際の会話では対象が`ai-security-audit`に変わった。いずれにせよ実装ではなく**判断のフェーズ**。「Huginnをai-security-auditの選択肢として組み込む」（GUIの1モードとして、等）は、既存コードへ大規模変更を加える前に統合方法そのものをひろと検討する必要がある。`run_nmap`/`capture_traffic`の追加も、対象スコープの許可（localhost限定か、THM
VPN範囲か等）をひろと決めてから着手する。

### 検討中の拡張案（2026-09-19、実インシデント対応を受けて。未着手・未確定）

今夜の`loki-killswitch`/`loki-protection`クラッシュループ対応は、Huginnの現行スコープでは「調査すらできない」ことを露呈した。Phase
6.3で読み取り専用ツール(`list_services`/`inspect_service`)は追加したが、それだけでは埋まらない、もっと構造的な穴が2つ見えている。どちらも設計判断が要るため、着手前にひろと相談する。

1.  **サービス健全性を独立した観測の起点にする**（現状は`ss`が唯一の一次観測でPhase
    3以来変わっていない。`list_services`は今のところ`inspect_process`と同じ「追加調査ツール」止まりで、hypothesesの中で言及されないと呼ばれる保証が無い）。`observe.py`の`ss`相当を、`systemctl list-units`ベースの独立したObservationとして持たせ、`main.py --check-services`のような形で「ネットワークとは無関係に、まず落ちてるサービスが無いか見る」経路を作る。これは`observe.py`の隣に`observe_services.py`を足す程度の実装量で済みそうだが、「2種類の観測をjudge()にどう同時に渡すか」（今のJUDGMENT_SCHEMAは`connections`前提で書かれている）は設計をやり直す必要がある。
2.  **定期実行・継続監視化**（今夜の根本原因は「誰も気づかなかった」ことで、Huginn自体はその日まで一度も動いていなかった）。`cron`等でHuginnを定期的に(例:
    1日1回)`--loop`実行し、`notable`なサービスや不審な接続が見つかった場合だけひろに通知する、という運用が考えられる。ただしこれは今日決めた「Huginnは自動実行しない、常に人間が起動する」という前提（§13）を部分的に変えることになるため、単独では決めない：
    -   通知だけ(検知→デスクトップ通知等)に留め、実行(ツールの自動承認範囲拡大)はしない、という線引きを維持するなら§13と矛盾しない
    -   通知の手段（`notify-send`？ `loki-protection`のように専用の通知経路を持つ？）も未定
    -   「1日1回」等の間隔、何を「通知に値する」と判断するかの基準も未定

どちらも次にHuginnへ着手するときの候補としてここに残す。今夜は実装しない。

------------------------------------------------------------------------

## 17. Agent Handoff Notes

この文書を読んだ開発エージェントは、以下を前提とすること。

1.  Huginnはチャットボットではなくローカル・セキュリティAIエージェントである。
2.  現在は構想・基盤構築段階である。
3.  ベースモデルは当面Qwen 3.5 4B + Ollamaを使用する。
4.  CPU推論を基本とする。
5.  モデルのファインチューニングは現段階では行わない。
6.  LLMへ任意shellアクセスを直接与えない。
7.  Tool executionはAgent Controllerで制御する。
8.  ObservationとLLMの推論を分離する。
9.  小さな実装単位でテストし、動作確認後に次へ進む。
10. 既存AI-EDRとの統合は将来フェーズとし、現段階で既存コードへ大規模変更を加えない。

**現在の推奨作業：Phase 1〜6は完了。次はPhase 7 --- AI-EDR
Integration。ただしこれは実装フェーズではなく、既存の`Loki-Hearing/ai-edr/agent_controller`との統合方法をひろと検討する判断フェーズ（§12）。**

------------------------------------------------------------------------

# Project Motto

> **Huginn --- Observe. Think. Act.**\
> 観測し、考え、行動する。\
> ただし、何を見て、なぜ考え、何をしたのかを人間が追えること。
