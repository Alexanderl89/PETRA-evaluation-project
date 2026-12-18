# Formal description of the pipeline

This document gives the full definition of PETRA that Section 4 of the paper summarizes.
The implementation is described in [parsing-and-grouping.md](parsing-and-grouping.md), [analysis-graph.md](analysis-graph.md) and [ranking.md](ranking.md).

## 1. Findings and identifiers

A Nessus report covers $n$ targets $T = \{t_1, \dots, t_n\}$, each identified by an IP address or a host name.
After grouping (Section 2), each target $t_i$ has its own set of findings

$$V_i = \{v_{i,1}, \dots, v_{i,m_i}\},$$

where the number of findings $m_i = |V_i|$ varies between targets.
Each finding is represented as

$$v = (\mathit{id}, \mathit{host}, \mathit{hostname}, \mathit{os}, \mathit{port}, \mathit{protocol}, \mathit{svc\_name}, \mathit{description}, \mathit{plugin\_output}).$$

The identifier has the form `T<i>.V<j>`, where $i$ is the position of the target in the report and $j$ the position of the finding's first report item among the target's report items, both counted from zero.
Because items that are grouped into earlier findings keep their positions, the $j$ of consecutive findings can skip numbers.
The same report always gives the same identifiers.

For a set of findings $X$, let

$$\mathrm{ids}(X) = \{\, x.\mathit{id} \mid x \in X \,\}.$$

Every agent preserves the identifier, so $v_j$, $s_j$, $a_j$ and $r_j$ below are successive versions of the same finding.

## 2. Grouping

Within one target, report items with the same key

$$(\mathit{plugin\_id}, \mathit{severity}, \mathit{description})$$

form one finding. Targets are never grouped with each other. An item without a plugin ID stays on its own.

Each item of a finding becomes an instance $(\mathit{port}, \mathit{protocol}, \mathit{service}, \mathit{output})$.
Exact duplicates are kept once, and each distinct `plugin_output` text is stored once.
What the models see:

- `port`, `protocol` and `svc_name` list each value once, in instance order.
- `plugin_output` is the text itself when all instances share one output, and otherwise each distinct output under a label listing every port that produced it, for example:

  ```
  [443/tcp https, 8443/tcp https]
  cert A

  [9443/tcp https]
  cert B
  ```

## 3. Severity scale

$$L = \{\mathit{info}, \mathit{low}, \mathit{medium}, \mathit{high}, \mathit{critical}\}, \qquad \mathit{info} \prec \mathit{low} \prec \mathit{medium} \prec \mathit{high} \prec \mathit{critical}.$$

The definitions are in Table 1 of the paper.

## 4. Per-target processing

Each target is processed independently. For a fixed target, write $V = \{v_1, \dots, v_m\}$.
Here $\mathit{sev}_\tau(s_j) \in L$ is the severity that the triage agent assigned to $s_j$, and $a_j \in A$ is the triage result for $s_j$. So $E$ holds the stripped findings to enrich, without their triage result, and $D$ holds the triage results of the findings rated info.

$$
\begin{aligned}
S &= \{\, \mu(v_j) \mid v_j \in V \,\}, & \mathrm{ids}(S) &= \mathrm{ids}(V),\\
A &= \tau(S), & \mathrm{ids}(A) &= \mathrm{ids}(S),\\
E &= \{\, s_j \in S \mid \mathit{sev}_\tau(s_j) \neq \mathit{info} \,\},\\
D &= \{\, a_j \in A \mid a_j.\mathit{id} \notin \mathrm{ids}(E) \,\}, & \mathrm{ids}(E) \cup \mathrm{ids}(D) &= \mathrm{ids}(S),\ \mathrm{ids}(E) \cap \mathrm{ids}(D) = \emptyset,\\
R &= \varepsilon(E; D), & \mathrm{ids}(R) &= \mathrm{ids}(E).
\end{aligned}
$$

### 4.1 Budgets

Limits on a single field are given in characters, while limits on a whole request are given as a share of the current model's context window. Since the models use different tokenizers, the number of tokens is estimated from the text length, at 1.7 characters per token.

| Constant | Value | Use |
|---|---|---|
| `MAX_STRIP_CHARS` | 4,000 characters | Strip shortens `plugin_output` above this |
| `STRIP_SHARE` | 25% | A strip request above this is first shortened by the summarizer |
| `WHOLE_SHARE` | 45% | Triage or enrichment sends everything in one request when it fits this |
| `TRIAGE_PART_SHARE` | 45% | Size of one triage part |
| `ENRICH_PART_SHARE` | 25% | Size of one enrichment part, leaving room for tool output |
| `MAX_PART_FINDINGS` | 150 | The most findings in one triage, enrichment or ranking request |
| Tool output control | 40% | Tool output is summarized when the conversation passes this |
| Conversation summary | 70% | Older messages are summarized into the first message above this |

### 4.2 Strip agent $\mu$

$$
\mu(v) =
\begin{cases}
\mathrm{strip}(v) & \text{if } |v.\mathit{plugin\_output}| > 4000,\\
v & \text{otherwise,}
\end{cases}
$$

where $|\cdot|$ is the length in characters and $\mathrm{strip}(v)$ replaces `plugin_output` with plain text of at most 4,000 characters, keeping every other field.
There is one request per long finding.
An empty reply, or one cut off by the output limit, is retried up to three times in all; after that the target fails at strip.

### 4.3 Triage agent $\tau$

$$A = \tau(S) = \{a_1, \dots, a_m\}, \qquad a_j = (s_j, \mathit{title}, \mathit{summary}, \mathit{severity}, \mathit{justification}),$$

where $\mathit{severity} = \mathit{sev}_\tau(s_j) \in L$.

- `title`: a short name for the specific weakness.
- `summary`: one or two sentences on the affected service or component and what the issue is.
- `justification`: one or two sentences on what in the finding's data drove the severity.

All of $S$ goes in one request when $|S| \le 150$ (`MAX_PART_FINDINGS`) and it fits `WHOLE_SHARE`.
Otherwise the findings are sorted by their lowest port and split into parts of at most `TRIAGE_PART_SHARE` and 150 findings, with a prompt saying that the model sees only part of the target.

### 4.4 Enrichment agent $\varepsilon$

$$R = \varepsilon(E; D) = \{\, r_j \mid s_j \in E \,\}, \qquad r_j = (s_j, \mathit{title}, \mathit{summary}, \mathit{severity}, \mathit{justification}, \mathit{enrichments}, \mathit{poc\_links}),$$

where title, summary, severity $\mathit{sev}_\varepsilon(r_j) \in L$ and justification are written anew.

- `enrichments`: a list of source records $e = (\mathit{title}, \mathit{ids}, \mathit{summary}, \mathit{references})$, where `ids` is a possibly empty list of identifiers (CVE, GHSA, …) and `references` a list of URLs.
- `poc_links`: a possibly empty list of links to proofs of concept or exploit code.

The findings in $E$ are sent without their triage result. The context set $D$ is sent with only `id`, `port`, `protocol`, `svc_name`, `title`, `summary`, `severity` and `justification`.

Tools: CVE and GHSA advisories, package advisories, NVD, CIRCL, CISA KEV, EPSS, exploits by CVE, HackTricks search, Tavily search, and through SearXNG: web search, query suggestions and reading a URL as Markdown (private addresses are blocked).

When $E$ and $D$ do not fit `WHOLE_SHARE` or exceed 150 findings, $E$ is sorted by port and split into parts of at most `ENRICH_PART_SHARE` and 150 findings. Each part receives only the context findings that share one of its ports.

## 5. Global ranking $\pi$

$$F = \{\, r \in R_1 \cup \dots \cup R_n \mid \mathit{sev}_\varepsilon(r) \neq \mathit{info} \,\}, \qquad Q = \pi(F) = \langle q_1, \dots, q_k \rangle, \quad k = \min(|F|, N).$$

Each $q_\ell$ is the identifier of one finding, $q_1$ is the finding to examine first, and $N$ is `TOP_N` (10).
Each finding in $F$ is reduced to $(\mathit{id}, \mathit{title}, \mathit{summary}, \mathit{severity}, \mathit{justification})$ from its enrichment result.

### Ranking in rounds

With $N = 10$ (`TOP_N`) and groups of at most `WHOLE_SHARE` and 150 findings (`MAX_PART_FINDINGS`):

```
kept ← F, in report order
loop:
    groups ← split kept, in order, into groups that fit
    if one group:                       return its top N
    if no group has more than N findings: stop with a warning, save nothing
    kept ← the top N of each group, combined in report order
```

Each request asks the model for only the top $\min(N, |G|)$ identifiers of its group $G$, not a full order of the group.

The kept findings are combined in report order, not group by group, so that a model that tends to repeat its input order does not favour the first group.

Example: 1,616 findings → 11 groups (10 × 150 + 116) → keep 11 × 10 = 110 → one group of 110 → its top 10 is the ranking.

## 6. Validation

For the triage and enrichment agents, with input set $X$, output set $Y$ and output schema $M$:

$$
\begin{aligned}
\mathrm{validate\_schema}(Y) &\iff \forall y \in Y : y \models M,\\
\mathrm{validate\_ids}(X, Y) &\iff \mathrm{ids}(Y) = \mathrm{ids}(X) \land |Y| = |\mathrm{ids}(Y)|,\\
\mathrm{validate}(X, Y) &\iff \mathrm{validate\_schema}(Y) \land \mathrm{validate\_ids}(X, Y).
\end{aligned}
$$

**Triage and enrichment** (`invoke_until_valid`): a reply that was cut off still yields its complete items. Valid items for pending identifiers are accepted, and the agent is asked again only for the identifiers still missing, with feedback on what was wrong (schema errors, unknown, duplicate or missing identifiers). The target fails after three consecutive retries that accept no new item.

**Ranking** (`check_top_reply`): for a group $G$, let $Y'$ be the reply's identifiers in reply order, keeping only those in $\mathrm{ids}(G)$ and only their first occurrence. The reply is accepted when $|Y'| \ge \min(N, |G|)$, and its first $\min(N, |G|)$ identifiers are the group's top. Unknown and repeated identifiers are dropped rather than rejected. Otherwise the group is asked again for its whole top list, with feedback on how many usable identifiers the reply had and which were unknown or repeated. Each group is retried up to five times. If any group fails, no ranking is saved.

**Repeated feedback** gets the line "This is retry N…", so no request is sent twice word for word.

## 7. Failures and resuming

- The state of each target is saved after every step. A failed or interrupted target resumes at the stage where it stopped, with everything already saved.
- A lost connection to the inference server is retried every 30 seconds for up to 5 minutes. A request that takes longer than one hour fails the target.

## 8. Known limits

- **Strip can loop.** Repetitive inputs, such as an open-port output of about 70,000 characters, made some models reason until the context was full. The cause is outputs that only repeat their own port, which grouping does not merge, combined with no limit on reasoning.
- **Ranking groups see only their own findings.** A finding just outside a group's top 10 is dropped, even if it would rank above the top of another group. This only matters when a round has several groups.
- **A missing identifier costs a whole request,** since the retry repeats the full payload.