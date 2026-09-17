# HUGINN CONCEPT

> **Huginn --- Observe. Think. Act.**\
> Lokiと共にセキュリティの世界を観測し、考え、行動するローカルAIエージェント。

**Status:** Phase 2 (Structured Analysis) complete\
**Last updated:** 2026-09-18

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
-   [ ] First observation tool
-   [ ] Tool abstraction
-   [ ] Tool calling
-   [ ] Scope / permission layer
-   [ ] Agent loop
-   [ ] RAG
-   [ ] AI-EDR integration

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
ハッカーの典型的な『SSH通過RDP』攻撃手口」という、入力fixtureに存在しない攻撃手法名を根拠なく挙げていた。schemaはJSONの*構造*を保証するだけで、内容の正しさは保証しないことを明記しておく（§4.3「LLMの回答を無条件に信用しない」の裏付け。将来的な対策はPhase
6のRAGで検討）。

この時点でもツール実行は行っていない。

### 次の最小単位：Phase 3 --- Observation

ローカルのネットワーク接続情報（`ss`）を実際に取得し、Structured
Observationとして`analyze()`へ渡す。`ss`の生出力をどこまで構造化してから渡すか（生テキストのままか、Pythonでパースした構造化データにするか）は設計判断が要るため、着手前に方針を検討する。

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

**現在の推奨作業：Phase 1・Phase 2は完了。次はPhase 3 --- Observation（`ss`によるローカルのネットワーク接続情報の取得）から着手する。**

------------------------------------------------------------------------

# Project Motto

> **Huginn --- Observe. Think. Act.**\
> 観測し、考え、行動する。\
> ただし、何を見て、なぜ考え、何をしたのかを人間が追えること。
