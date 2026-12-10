//! 연결 루프: 접속 → 인증 → (큐 내보내기 · 수신 처리 · ping) → 끊기면 백오프 뒤 다시.
//!
//! - 큐의 `send` 는 하나씩 보내고 서버의 `ack`/`nack` 를 기다린다(순서 보존). `ack` 면 큐에서 빼고 `sent` 에 기록, `nack` 면 빼고
//!   [`Inbound::Nack`](crate::Inbound::Nack) — 다시 보내지 않는다. 응답 전에 끊기면 남아 있다가 재접속 뒤 같은 바이트로 다시 간다
//!   (relay 는 같은 발신자의 같은 `msg_id` 에 멱등 `ack`).
//! - `status`·`session.*` 는 쓰면 끝(서버 응답 없음).
//! - 보내는 간격은 `send_interval` 로 늦춘다 — relay rate limit 에 걸리면 연결이 끊긴다. `error rate_limited` 를 받으면 길게 쉰다.
//! - 서버 `ping` 에는 `pong`. 서버에서 `idle_timeout` 동안 아무 프레임도 안 오면 끊고 다시 접속한다(조용히 죽은 서버).
//!   내 `ping` 뒤 `pong_timeout` 안에 아무 프레임도 없어도 끊는다(멈춘 relay 를 빨리 알아챔).
//! - `deliver` 는 [`keys::verify`](crate::keys::verify) → 봉투 열기(서명이 맞을 때만, e2e-envelope §4). 모르는 기기면
//!   `directory.list` 를 한 번 보내고 기다렸다 다시 본다. 코어에는 평문(`{enc: plain, text}`)만 넘긴다.
//! - 받는 기기 목록은 MLS 그룹이 정한다(묶음 22 — 옛 봉투 `recipients`·`stale_devices` 재암호화 #313 은 없다, #503). 새·폐기 기기는
//!   그룹 Commit 으로 반영되고, epoch 가 어긋난 행은 `nack stale_epoch` 를 받아 새 epoch 로 다시 봉인해 같은 `msg_id` 로 보낸다.
//! - 기기 폐기(#325·#1087): 요청을 받아 두었다가 응답 대기 중인 `send`·제어 요청이 없고, 받은 때 큐에 있던 행이 다 나갔거나
//!   그 행이 `revoke_flush_wait`(3초) 동안 한 칸도 줄지 않았으면 `device.revoke` 를 보낸다(뒤에 들어온 행은 기다리지 않는다).
//!   `device.revoked` 를 받으면 요청자에게 알리고 루프를 끝낸다(다시 접속하지 않음). 보내기 전에 끊기면 다음 접속으로 넘기고,
//!   보낸 뒤 응답 전에 끊기면 결과를 모르니 버린다 — 요청자는 `Unreachable`.
//! - 기기 등록(#364, 원격 relay 관리자): 폐기와 같이 큐가 빈 뒤 `device.register` 를 보내고 `device.registered` 나 ref 없는
//!   `error{handle_taken|protocol}` 을 그 요청의 답으로 본다(한 번에 하나라 짝이 맞는다). 끊기면 요청자는 `Unreachable`.
//! - `wss://` 는 rustls(ring, webpki 루트)로, `ws://` 는 로컬만([`tls::target`](crate::tls::target)).

use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use lodelai_crypto::sign_challenge;
use openmls_traits::OpenMlsProvider as _;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use lodelai_crypto::EnvelopeError;
use lodelai_effects::Rng;

use crate::keys::{self, Learned, Verdict};
use crate::outbox::{self, Store};
use crate::{AckHandle, Config, DeviceRegistered, Error, Inbound, RegisterRequest, RejectReason};

/// group Commit 하나를 가리키는 (gid, epoch, commit_hash).
pub type CommitKey = (String, u64, [u8; 32]);

/// (그룹, epoch, Commit 해시) → 그 Commit 을 낸 기기.
pub type FailedCommits = std::collections::HashMap<(String, u64, [u8; 32]), String>;

/// 받아 둔 기기 폐기·조직 나가기(#325·#1087).
pub struct RevokeReq {
    /// `true` 면 조직 나가기(`member.leave`).
    leave: bool,
    tx: oneshot::Sender<crate::Result<()>>,
    /// 받은 때의 큐 끝 — 이것까지 다 나가면 보낸다(뒤에 이 크레이트가 넣은 다시 들기·duty 행은 기다리지 않는다). 비었으면 `None`.
    upto: Option<i64>,
    /// 그 행 중 남은 수와, 그 수가 마지막으로 준 때(`revoke_flush_wait` 동안 그대로면 막힌 맨 앞 — 기다리지 않는다).
    left: usize,
    moved: Instant,
    /// `device.revoke`·`member.leave` 를 보냈다.
    sent: bool,
}

/// 폐기를 지금 보낼까(#1087): 받은 때의 큐 끝까지 다 나갔거나, 그 행이 `wait` 동안 한 칸도 줄지 않았거나, 승인 전(#888 — 쌓인
/// 것은 이 기기를 빼면 어차피 못 간다). 줄었으면 시계를 새로 둔다. 보낼 때 두고 가는 행 수를 함께 돌려준다.
fn revoke_due(r: &mut RevokeReq, store: &Store, held: bool, wait: Duration) -> Option<usize> {
    let left = match r.upto {
        None => 0,
        Some(q) => store.len_upto(q).unwrap_or(0),
    };
    if left == 0 || held {
        return Some(left);
    }
    if left < r.left {
        r.left = left;
        r.moved = Instant::now();
        return None;
    }
    (r.moved.elapsed() >= wait).then_some(left)
}

/// [`Shared::rejoining`]·[`Shared::rejoin_sent`] 를 클라이언트와 같이 쥐는 묶음.
#[derive(Clone, Default)]
pub struct RejoinPending(
    pub Arc<RejoinMap>,
    pub Arc<RejoinSentMap>,
    pub Arc<RejoinRedoMap>,
);

/// 그룹 id → 낸 external commit 의 (epoch, 해시).
pub type RejoinMap = std::sync::Mutex<std::collections::HashMap<String, (u64, [u8; 32])>>;
/// 그룹 id → (그 external commit 을 낸 때, 그 뒤 relay 의 다시 들기 신호를 또 받았나 — #1745).
pub type RejoinSentMap = std::sync::Mutex<std::collections::HashMap<String, (Instant, bool)>>;
/// 그룹 id → 결과를 놓친 external commit 을 걷은 때(#1745 — 새 external commit 을 낼 때까지).
pub type RejoinRedoMap = std::sync::Mutex<std::collections::HashMap<String, Instant>>;

pub struct Shared {
    pub config: Config,
    /// MLS 저장·서명(묶음 22). 메모리 큐로 띄운 시험([`crate::RelayClient::start_with_store`])만 `None`.
    pub mls: Option<Arc<Mls>>,
    /// 내 주소 `user@server`(Handshake 의 from).
    pub me_address: String,
    /// 메시지를 처리하며 relay 에 보낼 서명 없는 프레임(`commit_ack`·`commit_fail`) — 연결 루프가 프레임마다 비워 보낸다.
    pub out_frames: std::sync::Mutex<Vec<String>>,
    /// 거절돼 한 번 다시 낸 create Commit 행(§12-25 리뷰 ③ — 두 번째 거절이면 그룹을 지우고 실패).
    pub create_retried: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// 확정을 기다리는 내 사람 op Commit: (gid, epoch) → (앞서 무효된 횟수, 처음 행의 msg_id) — 같은 변경 3번 무효면 멈춤(§12-26 ⑤).
    /// 메모리에만 둔다(다시 켜면 다시 셈).
    pub commit_tries: std::sync::Mutex<std::collections::HashMap<(String, u64), (u32, String)>>,
    /// 사람 op Commit 의 같은 대상 마지막 변경(§12-27 ⓒ): (gid, op, subject) → change_id. 무효 뒤 다시 봉인할 때 더 나중 변경이
    /// 봉인됐으면 앞의 것은 보내지 않는다. 메모리에만.
    pub latest_change:
        std::sync::Mutex<std::collections::HashMap<(String, String, String), String>>,
    /// `stale_epoch` 로 돌아온 MLS 행: seq → (연달아 돌아온 횟수, 이때까지 다시 봉인하지 않음). 남의 Commit 이 relay 에서 확정을
    /// 기다리는 동안(최대 1시간) 같은 epoch 로 곧바로 relay 를 다시 두드리지 않게(§4-7). 메모리에만.
    pub row_wait: std::sync::Mutex<std::collections::HashMap<i64, (u32, Instant)>>,
    /// 그룹 epoch 가 움직였다([`wake_stale`]) — 연결 루프가 다음 차례에 그룹 변경 행의 `Boot::Backoff` 도 푼다
    /// ([`release_group_backoffs`]).
    pub epoch_moved: std::sync::atomic::AtomicBool,
    /// [`crate::RelayClient::send_waits`] — [`pick_row`] 가 쓴다.
    pub send_waits: Arc<std::sync::Mutex<Vec<crate::SendWait>>>,
    /// `send_waits` 가 바뀌면 깨운다.
    pub send_waits_changed: Arc<Notify>,
    /// rank k>0 로 받은 duty(§7): 이때가 되어도 아직 할 일이면 한다. 메모리에만 — 다시 접속하면 relay 가 같은 rank 로 다시 준다.
    pub duty_wait: std::sync::Mutex<Vec<(Instant, Value)>>,
    /// group Add 행이 가져온 KeyPackage: seq → 그것들. `stale_epoch` 로 다시 봉인할 때 다시 claim 하지 않는다(버린 Commit 의
    /// Welcome 은 relay 가 받지 않아 아무도 쓰지 않았다 — claim 상한·KeyPackage 를 아낌). 행이 끝나면 지운다. 메모리에만.
    pub row_kps:
        std::sync::Mutex<std::collections::HashMap<i64, Vec<openmls::prelude::KeyPackage>>>,
    /// 주기 Update 때를 마지막으로 본 때(`Config::update_check` 마다 본다).
    pub update_checked: std::sync::Mutex<Option<Instant>>,
    /// external commit 으로 다시 들어가는 중인 group: gid → (epoch, commit_hash). openmls 가 보낼 때 이미 merge 하므로 무효·거절이면
    /// 그 상태를 버리고 다시 들어간다. 메모리에만 — 다시 켜면 relay 가 접속 때 `rejoin_needed` 를 다시 준다.
    pub rejoining: Arc<RejoinMap>,
    /// 그 external commit 을 낸 때 — 확정을 기다리는 동안 그 그룹에 보낼 글을 쥐는 상한([`REJOIN_HOLD`])에 쓴다(#1733).
    /// [`rejoining`](Self::rejoining) 에 그 그룹이 있을 때만 뜻이 있다(없으면 볼 때 지운다). 둘째 값은 낸 뒤 relay 의
    /// `rejoin_needed` 가 그 그룹으로 또 왔나(#1745 — 「너는 아직 잎이 아니다」: 확정 창이 지나도록 그대로면 결과를 놓친 것).
    /// external commit 을 낼 때마다 새로 쓴다(앞 시도의 신호가 새 시도를 걷지 않게).
    pub rejoin_sent: Arc<RejoinSentMap>,
    /// 결과를 놓친 external commit 을 걷고([`rejoin_abandon`]) 새로 드는 중인 group → 걷은 때(#1745). 걷으면 로컬 그룹이 없어
    /// 그 전부터 큐에 있던 그 그룹 글(새 다시 들기 행보다 앞)이 바로 뽑혀 `unroutable` 로 끝난다 — 새 external commit 을 낼
    /// 때까지([`REJOIN_HOLD`] 안) 쥔다. 낸 뒤는 [`rejoining`](Self::rejoining) 이 이어 쥔다.
    pub rejoin_redo: Arc<RejoinRedoMap>,
    /// 이 relay 가 그룹을 쓰나(22 §12-30): 연결마다 101 의 [`crate::blobio::FEATURES_HEADER`] 로 다시 정한다. 줄이 없으면 모름
    /// `None`(그룹 시작을 해 보고, `unroutable` 이면 `false`).
    pub groups: std::sync::Mutex<Option<bool>>,
    /// 처리하지 못해 `commit_fail` 한 group Commit (gid, epoch, hash) — 그것이 확정되면 내 몫이 깨진 것이라 external commit 으로
    /// 다시 들어간다(§4-7). 메모리에만.
    /// 깨짐 꼴로 fail 한 Commit → 그 Commit 을 낸 기기(#819 — 무효 셈은 서로 다른 낸 기기를 센다).
    pub failed_commits: std::sync::Mutex<FailedCommits>,
    /// 0.2.6 #809: 열지 못해 `Inbound::Unreadable` 로 낸 글의 msg_id — 그 `delivered_ack` 에 `unreadable` 을 싣는다. 메모리에만
    /// (재시작 뒤 다시 받으면 다시 못 열어 다시 적힌다).
    pub unreadable_acks: std::sync::Mutex<std::collections::HashSet<String>>,
    /// #1248 이 relay 가 `status.agent_unavailable` 을 아나(기능 표시 `status_agent_unavailable`) — 연결마다 다시 정한다.
    /// 모르면 큐의 status 에서 그 칸을 빼고 보낸다(옛 relay 는 모르는 칸을 error{protocol} 로 다룸).
    pub agent_unavailable_ok: std::sync::atomic::AtomicBool,
    /// #1947 이 relay 가 중단 사유 `undeliverable` 을 아나(기능 표시 `abort_undeliverable`) — 연결마다 다시 정한다. 모르면
    /// 큐의 status 에서 그 사유를 `session_exited` 로 바꿔 보낸다(옛 relay 는 모르는 중단 사유를 프레임째 거절한다).
    pub abort_undeliverable_ok: std::sync::atomic::AtomicBool,
    /// 못 엶 보고(`delivered_ack{unreadable}`)를 미루고 흘리는 줄([`UnreadableQueue`]). 메모리에만.
    pub unreadable_queue: std::sync::Mutex<UnreadableQueue>,
    /// 그룹 다시 들기 신호가 왔을 때 이미 큐에 있던 다시 들기 행의 gid — 물러섬을 풀고 지금 다시 한다(#599 ②). 메모리에만.
    pub rejoin_now: std::sync::Mutex<std::collections::HashSet<String>>,
    /// 받은 Welcome 으로 방금 생긴 1:1·내 기기 그룹의 gid(#839) — 그 대화로 가는 물러선 send 행을 지금으로 당긴다
    /// ([`release_joined_backoffs`]). 메모리에만.
    pub pair_joined: std::sync::Mutex<std::collections::HashSet<Vec<u8>>>,
    /// 잎 자격 없는 내 다른 기기를 기다리며 물러선 내 기기 대화 send 행(알림시험 흔들림 (a)) — 디렉터리가 바뀌어 그 기기의 잎
    /// 자격이 생기면 지금으로 당긴다([`release_self_waits`]). 메모리에만.
    pub self_wait: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// 디렉터리를 새로 받았다 — [`release_self_waits`] 가 다시 본다.
    pub self_wait_dir: std::sync::atomic::AtomicBool,
    /// #846 (b): 받을 기기의 KeyPackage 가 없어 물러선 행(1:1·내 기기 일·그룹 Add) — [`release_kp_waits`] 가 당긴다. 메모리에만.
    pub kp_waits: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// 보내고 그 뒤 ping 의 pong 을 기다리는 답 없는 행: (seq, 그 ping 번호). 연결마다 비운다. 메모리에만.
    pub unacked_rows: std::sync::Mutex<Vec<(i64, u64)>>,
    /// #846 (b): KeyPackage 가 생겼을 신호(같은 대상 duty `add_device` 를 다시 받음 — relay 가 그 기기 KP 를 받은 순간 다시 보낸다,
    /// 또는 내 기기 목록·접속이 바뀐 디렉터리). 다음 차례에 [`Shared::kp_waits`] 를 지금으로.
    pub kp_release: std::sync::atomic::AtomicBool,
    /// #1517 relay 가 시킨 `remove_device` 의 「산 기기 아님」 확인 — 이번 접속의 디렉터리 셈·기다리는 행·감사 줄 낸 일.
    pub duty_guard: std::sync::Mutex<crate::duty_guard::Guard>,
    /// 디렉터리를 받아 다시 볼 그 행들 — [`release_duty_waits`] 가 당긴다. 메모리에만.
    pub duty_wake: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// 마지막 디렉터리의 내 기기(id, online) — 바뀌면 [`Shared::kp_release`]. 메모리에만.
    pub own_devices_seen: std::sync::Mutex<Option<Vec<(String, bool)>>>,
    /// #888 이 기기가 아직 승인 전(내 뿌리 사슬 밖)이다 — 큐 비우기를 멈추고 쌓인 보낸 글은 `ThisDeviceUnconfirmed` 로 기다린다.
    /// 디렉터리마다 다시 정하고([`crate::keys::device_pending`]), relay 가 큐 프레임을 `device_unconfirmed` 로 거절해도 켠다.
    /// 메모리에만(다시 붙으면 첫 디렉터리가 다시 정한다).
    pub held_pending: std::sync::atomic::AtomicBool,
    /// 디렉터리 전에 온 `rejoin_needed` 의 처음 보는 pair·self(g025f — 데이터를 잃은 기기는 reset 올리기 직후 디렉터리보다 먼저
    /// 받는다) — 디렉터리를 받으면 다시 본다. 메모리에만(다시 접속하면 relay 가 다시 준다).
    pub rejoin_unknown: std::sync::Mutex<Vec<String>>,
    /// 확정된 Commit 을 처리하지 못해 다시 들기를 넣은 (gid, epoch) — 같은 것으로는 한 번만(판 어긋남 등으로 같은 오류가
    /// 되풀이될 때 다시 들기 고리가 돌지 않게, hosted 11-04 B 판정). 메모리에만.
    pub rejoin_once: std::sync::Mutex<std::collections::HashSet<(String, u64)>>,
    /// 받은 group external commit (gid, epoch, hash) → 스스로 든 기기 — 확정되면 그 기기에 그룹 이름을 다시 보낼지 본다(#577).
    /// 메모리에만(확정은 보통 몇 분 안).
    pub external_joiners: std::sync::Mutex<std::collections::HashMap<CommitKey, String>>,
    /// 내 group 주기 Update Commit 의 해시 — 그것이 확정될 때만 Update 셈을 다시 한다(Add 만 든 Commit 은 내 잎 키를 바꾸지
    /// 않는다). 메모리에만 — 다시 켜면 셈은 한 시간 뒤 다시 낸다.
    pub self_updates: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
    /// 그룹별 디렉터리 때문의 Commit 다시(Retry) 수와 마지막으로 `directory.list` 를 당긴 때(ms) — [`retry_pull`](#725).
    pub dir_pulls: std::sync::Mutex<std::collections::HashMap<String, (u32, i64)>>,
    /// relay `groups` 가 알려 준 내 group 들(헤더 값 — §7 새 기기가 스스로 들어갈 후보). 메모리에만.
    pub known_groups: std::sync::Mutex<Option<std::collections::BTreeSet<String>>>,
    /// #846 ①: 마지막 relay `groups`(지금 멤버인 그룹 전체)의 gid 들과 마지막으로 낸 [`Inbound::GroupsJoining`] 의 빠진 gid —
    /// 바뀔 때만 낸다. 메모리에만.
    #[allow(clippy::type_complexity)]
    pub joining_sent: std::sync::Mutex<(
        Option<std::collections::BTreeSet<String>>,
        Option<std::collections::BTreeSet<String>>,
    )>,
    /// #1977 마지막으로 코어에 들어가는 중인 사람이 있다고 낸 그룹(그룹 주소) — 다음 `groups` 에서 joining 이 비거나 그룹이
    /// 빠지면 빈 목록을 한 번 내 코어의 '들어가는 중' 줄·늦춘 들이기를 걷게. 메모리에만(다시 붙으면 코어도 처음 groups 로 맞춘다).
    pub joining_reported: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// 다시 들어가기가 끝난 대화(그룹 id 바이트) → 끝난 시각(ms). 그보다 먼저 넣은 다시 들어가기 행은 겹친 것이라 뺀다(#577).
    /// 메모리에만.
    pub rejoined: std::sync::Mutex<std::collections::HashMap<Vec<u8>, i64>>,
    /// 새 기기 스스로 들어가기(§7)로 이번 실행에 이미 행을 넣은 group.
    pub orphan_tried: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// 내 기기 그룹(self) 시작([`due_self_start`])을 이 연결에서 마지막으로 본 잎 자격 내 다른 기기 집합 — (연결 × 집합)마다
    /// 한 번. 붙을 때 비운다. 메모리에만.
    pub self_start_tried: std::sync::Mutex<Option<Vec<String>>>,
    /// 다시 들어가기(external commit)를 만들지 못한 횟수, 행 seq 별(#577 §9 — 끊긴 옛 잎이 아직 트리에 있으면 남이 빼 줄 때까지
    /// 짧게 다시 본다). 메모리에만.
    pub rejoin_fails: std::sync::Mutex<std::collections::HashMap<i64, u32>>,
    /// 받아 둔 GroupInfo 답, 행 seq 별(#2225). 답이 왔을 때 그 행이 차례가 아니면(다른 대상의 행이 나가는 중) 여기 두고, 그 행이
    /// 다시 차례가 되면 [`rejoin_step`] 이 꺼내 external commit 을 만든다. 큰 GroupInfo 를 받아 채운 것도 같다. 붙을 때 비운다.
    pub rejoin_answers: std::sync::Mutex<std::collections::HashMap<i64, Value>>,
    /// #2230 임자 없는 내 pending 때문에 relay 에 그 그룹의 epoch 를 물은 것(gid → [`PendingAsk`]). 이번 연결에만 — 붙을 때 비운다.
    pub pending_asks: Arc<std::sync::Mutex<std::collections::HashMap<String, PendingAsk>>>,
    /// #2222 닫혔던 1:1(로컬 그룹의 상대 잎이 모두 죽음, [`crate::mls_conn::pair_peer_gone`])에 보내기 전에 relay 에 그 그룹이
    /// 있는지 물어 둔 것(gid → `(Some(행), 물은 때)` = 그 다시 들기 행으로 묻는 중, `(None, 때)` = 있다는 답을 받은 때). 묻는 중 표시는
    /// **그 행의 답에만** 쓴다 — 행이 답 없이 사라져 표시만 남아도 뒤의 진짜 다시 들기 답을 삼키지 않게. 있으면 그대로 봉하고(상대 새 기기가 스스로
    /// 들어오는 보통의 기기 바꿈), 없으면 로컬 그룹을 걷어 그 글이 처음 열기로 나간다. 메모리에만.
    pub pair_probe: std::sync::Mutex<PairProbes>,
    /// 시험용(#2225): 켜면 `group_info` 답을 받지 않은 것처럼 버린다(relay 가 답하지 않는 틈을 만든다).
    pub drop_group_info: Arc<std::sync::atomic::AtomicBool>,
    /// 시험용(#2225): 켠 동안 큰 Handshake 올리기를 시작하지 않고 쥔다(올리는 중인 틈을 만든다).
    pub hold_mls_up: Arc<std::sync::atomic::AtomicBool>,
    /// relay 가 뒤늦은 폐기 증명을 받는다(기능 표시 `late_revoke_proof`, #1479) — 접속마다 다시 정한다.
    pub late_proof: std::sync::atomic::AtomicBool,
    /// 이 접속에서 보내고 답을 기다리는 뒤늦은 폐기 증명의 대상(하나씩). `Some("")` = 거절돼 이 접속에서는 그만.
    pub late_proof_sent: std::sync::Mutex<Option<String>>,
    /// 다시 들어가기를 잇달아 못 만든 까닭과 코어에 알려 둔 상태, 그룹 id 별(#1479). 들어가거나 그만두면 걷는다. 메모리에만 —
    /// 다시 켜면 처음부터 세어 다시 알린다.
    pub rejoin_waiting: std::sync::Mutex<std::collections::HashMap<Vec<u8>, RejoinWait>>,
    /// blob 칸이 있어 받아 채운 뒤 처리할 것(§5c). 연결 루프가 하나씩 받는다. 메모리에만 — ack 하지 않았으니 다시 접속하면
    /// relay 가 다시 준다.
    pub blob_jobs: std::sync::Mutex<VecDeque<BlobJob>>,
    /// '다시 받기'로 다시 들어갈 그룹(헤더 값, [`crate::RelayClient::rejoin_conversation`]).
    pub rejoin_asks: Arc<std::sync::Mutex<Vec<String>>>,
    /// '지금 끊기'로 이 기기를 끊는 중([`crate::RelayClient::hold_group_deliveries`], #577) — 그룹 응용 글은 받지도 ack 하지도
    /// 않는다. relay 큐에 남아 폐기 때 보낸 쪽에 `recipient_device_changed` 가 가고, 새 기기가 든 뒤 다시 온다.
    pub holding: Arc<std::sync::atomic::AtomicBool>,
    /// 받지 않기를 풀었다(끊기 실패) — 연결 루프가 다시 접속해 그동안 ack 하지 않은 글을 relay 에서 다시 받는다(relay 는 접속 때만
    /// 다시 준다).
    pub unheld: Arc<std::sync::atomic::AtomicBool>,
    pub store: Arc<Store>,
    /// 폐기 증명 `at`(relay 와 같은 시계 — 시험은 가짜 시계).
    pub clock: Arc<dyn lodelai_effects::Clock>,
    pub wake: Arc<Notify>,
    /// #1033 즉시 탐침: 보내기·네트워크 바뀜 등에서 깨우면 ping 하나를 바로 보내 `pong_timeout` 안에 답이 없으면 끊음으로.
    pub probe: Arc<Notify>,
    /// 물러서 기다리는 중이면 지금 바로 다시 붙는다([`crate::RelayClient::reconnect_now`]). `notify_waiters` 로만 깨운다 —
    /// 기다리는 중이 아닐 때 온 것이 남아 나중 물러섬을 건너뛰지 않게.
    pub kick: Arc<Notify>,
    pub directory: Arc<RwLock<Value>>,
    pub inbound: mpsc::Sender<Inbound>,
    pub shutdown: watch::Receiver<bool>,
    /// 기기 폐기 요청(#325) — `true` 면 조직 나가기(`member.leave`, 묶음 5). 응답 `device.revoked` 면 `Ok`,
    /// `error{last_admin}`(묶음 5)이면 [`crate::Error::LastAdmin`].
    pub revoke: mpsc::UnboundedReceiver<(bool, oneshot::Sender<crate::Result<()>>)>,
    /// 받아 둔 폐기 요청(#1087). 접속 밖에 두어 보내기 전에 끊기면 다음 접속으로 넘긴다.
    pub revoke_req: Option<RevokeReq>,
    /// 응답이 ref 없이 오는 제어 요청(#339 내 다른 기기 끊기, #355 조직 관리자 동작). 한 번에 하나 — 응답에 상관 필드가 없다.
    pub control: mpsc::UnboundedReceiver<(Control, oneshot::Sender<ControlAnswer>)>,
    /// 기기 등록 요청(#364). 응답 `device.registered`·`error` 를 받으면 보낸다.
    pub register: mpsc::UnboundedReceiver<RegisterRequest>,
    /// 프로필 사진 받기(묶음 15 B9). 연결 중일 때 하나씩 작업으로.
    pub avatar_get: mpsc::UnboundedReceiver<crate::files::AvatarFetch>,
    pub history_ops: mpsc::UnboundedReceiver<crate::files::HistoryOp>,
    /// 입력 중 표시(`typing`, 묶음 36 #613) — 큐에 넣지 않는다. 연결 중이면 바로 보내고, 끊긴 사이 온 것은 다음 접속 때 버린다.
    pub typing: mpsc::UnboundedReceiver<Value>,
    /// 내 기기 흘림(#870 own_stream) — 큐에 넣지 않는다. 끊긴 사이 온 것은 다음 접속 때 버린다.
    pub own_stream: mpsc::UnboundedReceiver<OwnOut>,
    /// 흘림 줄(#1042) — [`crate::Client::own_stream`] 이 넣고 이 루프가 예산 안에서 꺼내 봉인해 보낸다. 접속마다 비운다.
    pub own_pace: Arc<std::sync::Mutex<crate::own_pace::Pacer>>,
    /// 난수(새 `msg_id`·MLS).
    pub rng: Arc<dyn Rng>,
    /// #870 맥 잠듦 — 닫는 이유·잠듦 문.
    pub away: Arc<Away>,
    /// #1249 보낼 「에이전트 문제」 알림 하나(`own_alert{kind:"trouble"}`) — [`crate::Client::own_alert_trouble`] 이 세우고
    /// 보냈거나 풀렸으면([`crate::Client::own_alert_trouble_drop`]) 내린다. 끊긴 사이에도 남아 다음 접속 때 나간다.
    pub trouble: Arc<std::sync::atomic::AtomicBool>,
    /// #2137 보낼 「내 글이 안 들어감」 알림 하나(`own_alert{kind:"undelivered"}`) — [`crate::Client::own_alert_undelivered`] 가
    /// 세우고 보냈으면 내린다. 끊긴 사이에도 남아 다음 접속 때 나간다(버리면 그 글의 실패가 영영 조용하다).
    pub undelivered: Arc<std::sync::atomic::AtomicBool>,
    /// #2338 보낼 「맥 작업 화면에서 기다림」 알림 하나(`own_alert{kind:"waiting"}`) — [`crate::Client::own_alert_waiting`] 가
    /// 세우고 보냈거나 기다림이 다 풀렸으면([`crate::Client::own_alert_waiting_drop`]) 내린다. 끊긴 사이에도 남아 다음 접속 때 나간다.
    pub waiting: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 보낼 「맥이 켜져 밀린 글이 감」 알림 하나(`own_alert{kind:"mac_back_sent"}`) — [`crate::Client::own_alert_mac_back_sent`]
    /// 가 세우고 보냈으면 내린다. 끊긴 사이에도 남아 다음 접속 때 나간다.
    pub mac_back_sent: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 보낼 「맥이 켜져 에이전트를 열 수 있음」 알림 하나(`own_alert{kind:"mac_back_launch"}`) —
    /// [`crate::Client::own_alert_mac_back_launch`] 가 세우고 보냈으면 내린다. 끊긴 사이에도 남아 다음 접속 때 나간다.
    pub mac_back_launch: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 지금 붙은 relay 가 `own`·`own_alert_mac_back` 을 다 알리나(붙을 때마다 다시 적음) — 맥이 caps `notify_back` 을
    /// 싣는 조건([`crate::Client::own_alert_mac_back_known`]).
    pub mac_back_known: Arc<std::sync::atomic::AtomicBool>,
    /// #2439 지금 붙은 relay 가 `own`·`own_control_files` 를 다 알리나(붙을 때마다 다시 적음) — 맥이 caps `type_files` 를
    /// 싣는 조건([`crate::Client::own_control_files_known`]).
    pub own_files_known: Arc<std::sync::atomic::AtomicBool>,
    /// #2593 지금 연결이 hello.own_read 를 실었나(붙을 때마다 다시 적음) — 코어가 own_read 를 보내는 조건
    /// ([`crate::Client::own_read_known`]).
    pub own_read_known: Arc<std::sync::atomic::AtomicBool>,
}

/// #870 맥 잠듦: relay 는 닫는 프레임(code 1000)의 reason 이 글자 그대로 `sleep`·`quit` 면 그 이유를, 그 밖(없음·망 끊김)은
/// `lost` 를 디렉터리 내 기기 항목 `away` 로 적는다. 이 칸은 옛 relay 도 그냥 넘기므로 기능 표시 없이 늘 싣는다.
pub struct Away {
    /// 멈출 때(shutdown) 닫는 프레임에 `quit` 를 싣는다 — 앱 종료([`crate::RelayClient::quit`]).
    pub quit: std::sync::atomic::AtomicBool,
    /// 멈출 때(shutdown) 닫는 프레임에 `sleep` 을 싣는다 — 휴대폰이 뒤로 감([`crate::RelayClient::close_background`]). 동료 쪽엔
    /// 맥 잠듦과 같은 '자리 비움'(이유 없이 닫으면 lost = 연결 끊김으로 보였다, 11-10 아이폰 relay 로그).
    pub background: std::sync::atomic::AtomicBool,
    /// 잠듦([`crate::RelayClient::sleep`]) — 참이면 붙은 연결을 `sleep` 으로 닫고 거짓이 될 때까지(깸, 또는 깨어 있는
    /// 시간 [`ASLEEP_MAX`]) 다시 붙지 않는다.
    pub asleep: watch::Sender<bool>,
    /// 잠듦을 받아들였다 — 연결이 없다(닫는 프레임을 보낸 뒤). 깨면 거짓.
    pub slept: watch::Sender<bool>,
}

impl Away {
    #[must_use]
    pub fn new() -> Self {
        Self {
            quit: std::sync::atomic::AtomicBool::new(false),
            background: std::sync::atomic::AtomicBool::new(false),
            asleep: watch::channel(false).0,
            slept: watch::channel(false).0,
        }
    }
}

impl Default for Away {
    fn default() -> Self {
        Self::new()
    }
}

/// 잠듦 문이 깸 알림 없이도 저절로 열리는 때 — 깨어 있는 시간으로(tokio 시계는 맥이 자는 동안 멈춘다). 잠들기 알림 뒤 OS 는
/// 길어야 30초 남짓 안에 잔다 — 깸 알림을 놓쳐도 연결이 영영 서지 않는 조용한 실패가 없게.
pub const ASLEEP_MAX: Duration = Duration::from_secs(45);

/// 닫는 프레임이 실제로 나갈 때까지 기다리는 상한(잠들기·앱 종료).
const CLOSE_FLUSH: Duration = Duration::from_millis(800);

/// 닫는 프레임 — `reason` 이 있으면 code 1000 + 그 글자.
fn close_message(reason: Option<&'static str>) -> Message {
    Message::Close(
        reason.map(|r| tokio_tungstenite::tungstenite::protocol::CloseFrame {
            code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal,
            reason: r.into(),
        }),
    )
}

/// 이 기기의 MLS 상태: openmls provider(같은 DB 파일의 `mls_*`)와 기기 키 Signer.
pub struct Mls {
    pub provider: crate::mls::Provider,
    pub signer: crate::mls::DeviceSigner,
}

/// 내 기기 하나에 흘릴 것(#870 [`crate::Client::own_stream`]).
#[derive(Debug)]
pub struct OwnStreamOut {
    pub to_device: String,
    pub data: Vec<u8>,
    pub checkpoint: bool,
}

/// 내 기기 쪽으로 큐 없이 바로 보내는 것(#870) — 연결 중이고 relay 가 own 을 알 때만, 아니면 버린다.
pub enum OwnOut {
    /// 흘림 줄([`Shared::own_pace`])에 새 것이 들어왔다 — 예산 안의 것을 내보낸다(#1042).
    Paced,
    /// '승인 기다림'(`own_alert`, 본문 없음) — relay 가 붙지 않은 내 다른 기기에 고정 문구 푸시(기기마다 1분에 1번). 값은
    /// 넣은 때 — 끊긴 사이 쌓인 것은 [`ALERT_KEEP`] 안이면 다시 붙은 뒤 하나만 보낸다.
    Alert(Instant),
    /// 사용량 한도 가까움(`own_alert{kind:"usage"}`, #890) — relay 가 `own_alert_kinds` 를 알릴 때만, 끊긴 사이 것은 버린다.
    UsageAlert,
    /// 에이전트 문제(`own_alert{kind:"trouble"}`, #1249) — 깨우기만 한다. 보낼지는 [`Shared::trouble`] 이 쥔다(끊긴 사이 것도
    /// 다음 접속 때 하나 — 한 원인에 한 번이라 버리면 영영 조용하다).
    Trouble,
    /// 내 글이 안 들어감(`own_alert{kind:"undelivered"}`, #2137) — 깨우기만 한다. 보낼지는 [`Shared::undelivered`] 가 쥔다
    /// (끊긴 사이 것도 다음 접속 때 하나).
    Undelivered,
    /// 맥 작업 화면에서 기다림(`own_alert{kind:"waiting"}`, #2338) — 깨우기만 한다. 보낼지는 [`Shared::waiting`] 이 쥔다(끊긴
    /// 사이 것도 다음 접속 때 하나, 그새 풀렸으면 내려져 안 감).
    Waiting,
    /// 맥이 켜져 밀린 글이 감(`own_alert{kind:"mac_back_sent"}`, #2450 ⑤) — 깨우기만 한다. 보낼지는 [`Shared::mac_back_sent`] 가 쥔다.
    MacBackSent,
    /// 맥이 켜져 에이전트를 열 수 있음(`own_alert{kind:"mac_back_launch"}`, #2450 ⑤) — 깨우기만 한다. 보낼지는
    /// [`Shared::mac_back_launch`] 가 쥔다.
    MacBackLaunch,
    /// 실시간 현황(`own_live`, #882) — relay 가 `own_live` 를 알릴 때만, 끊긴 사이 것은 버린다.
    Live(OwnLive),
}

/// `own_live` 의 값 — 이 맥의 에이전트 합(숫자만).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OwnLive {
    pub busy: u32,
    /// `trust`·`start` 는 빼고 센 승인 기다림.
    pub approval: u32,
    pub question: u32,
    /// #1749 폴더 신뢰 물음에 멈춘 에이전트 수 — relay 가 `own_live_waits` 를 모르면 프레임에서 `approval` 에 더한다.
    pub trust: u32,
    /// #1749 시작 확인 물음에 멈춘 에이전트 수 — 위와 같다.
    pub start: u32,
    /// #2325 작업 화면 창이 사람을 기다리는 에이전트 수 — relay 가 `own_live_dialog` 를 모르면 프레임에서 `question` 에 더한다.
    pub dialog: u32,
    /// 처리 중인 것 가운데 가장 오래된 턴의 시작 시각(RFC 3339). 처리 중이 없거나 모르면 없음.
    pub oldest: Option<String>,
    /// #1104 에이전트 줄(쉬는 것 없음) — 기다리는 것(세션 순) 뒤에 처리 중(턴 시작이 이른 순), 자르지 않은 것. 상태별 차례와
    /// 6줄 자르기는 [`own_live_frame`] 이 접은 뒤에 한다. `own_live.want.items` 가 참일 때만 코어가 채운다 — relay 가
    /// `own_live_items` 를 모르면 싣지 않는다.
    pub items: Vec<OwnLiveItem>,
}

/// #1104 `own_live` 의 에이전트 한 줄.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnLiveItem {
    /// 그 에이전트의 own_state `conv`(8 hex).
    pub id: String,
    /// `approval`·`question`·`dialog`·`trust`·`start`·`busy`.
    pub st: &'static str,
    /// 지금 턴 시작(RFC 3339, 처리 중 줄에만·모르면 없음).
    pub since: Option<String>,
}

/// `own_live` 의 줄 상한(선 계약 `maxItems`).
pub const OWN_LIVE_ITEMS_MAX: usize = 6;

/// `own_live` 줄의 상태 차례(선 계약, relay `ItemSt::ORDER` 와 같다 — relay 시험 `item_order_is_wire_order` 가 같은 글줄을 본다).
const OWN_LIVE_ST_ORDER: [&str; 6] = ["approval", "question", "dialog", "trust", "start", "busy"];

/// `own_live` 프레임 — 수는 선 계약 상한(999)으로 자른다. 줄은 relay 가 `own_live_items` 를 알 때만(`items`), 앞 6 줄.
///
/// #1749 relay 가 `own_live_waits` 를 모르면(`waits` 거짓) 맥에서만 답하는 기다림 둘(`trust`·`start`)을 승인 기다림으로
/// **접는다**: 수는 `approval` 에 더하고 줄 `st` 는 `approval`. 스키마가 닫혀 있어 그냥 보내면 프레임이 통째로 버려진다.
/// 접기는 차례 매기기·6줄 자르기보다 앞이다 — 접은 프레임은 이 기능 전의 맥이 내던 것과 같다(relay 의 기기별 접기
/// `merge_items(fold)`·`Agg::folded` 와 같은 규칙).
///
/// #2325 relay 가 `own_live_dialog` 를 모르면(`dialog` 거짓) 작업 화면 창 기다림을 질문 기다림으로 같은 식으로 접는다.
fn own_live_frame(l: &OwnLive, items: bool, waits: bool, dialog: bool) -> String {
    let st_of = |st: &'static str| match st {
        "trust" | "start" if !waits => "approval",
        "dialog" if !dialog => "question",
        s => s,
    };
    let question = if dialog {
        l.question
    } else {
        l.question.saturating_add(l.dialog)
    };
    let approval = if waits {
        l.approval
    } else {
        l.approval.saturating_add(l.trust).saturating_add(l.start)
    };
    let mut v = json!({
        "t": "own_live",
        "busy": l.busy.min(999),
        "approval": approval.min(999),
        "question": question.min(999),
    });
    if waits {
        v["trust"] = json!(l.trust.min(999));
        v["start"] = json!(l.start.min(999));
    }
    if dialog {
        v["dialog"] = json!(l.dialog.min(999));
    }
    if let (Some(o), true) = (&l.oldest, l.busy > 0) {
        v["oldest"] = json!(o);
    }
    if items && !l.items.is_empty() {
        let rank = |st: &str| OWN_LIVE_ST_ORDER.iter().position(|s| *s == st);
        let mut rows: Vec<(&'static str, &OwnLiveItem)> =
            l.items.iter().map(|i| (st_of(i.st), i)).collect();
        // 같은 상태 안에서는 코어가 준 차례 그대로(안정 정렬).
        rows.sort_by_key(|(st, _)| rank(st));
        v["items"] = rows
            .into_iter()
            .take(OWN_LIVE_ITEMS_MAX)
            .map(|(st, i)| {
                let mut r = json!({"id": i.id, "st": st});
                if let Some(t) = &i.since {
                    r["since"] = json!(t);
                }
                r
            })
            .collect();
    }
    v.to_string()
}

/// `own_alert` 프레임. 카드 알림은 늘 종류 없이(옛 relay 도 받는 꼴), 사용량 알림은 relay 가 종류를 알 때만(`kinds`) —
/// 모르는 relay 에 보내면 종류 없는 카드 문구로 나가므로 아예 보내지 않는다(#890).
fn own_alert_frame(usage: bool, kinds: bool) -> Option<String> {
    match (usage, kinds) {
        (false, _) => Some(json!({"t": "own_alert"}).to_string()),
        (true, true) => Some(json!({"t": "own_alert", "kind": "usage"}).to_string()),
        (true, false) => None,
    }
}

/// 쥐고 있던 「에이전트 문제」 알림(#1249)을 낼 프레임 — relay 가 `own`·`own_alert_trouble` 을 다 알릴 때만. 모르는 relay 면
/// 보내지 않고 쥔 것도 내린다(`own_alert_kinds` 만 아는 relay 는 모르는 값의 프레임을 버리고, 뒤늦게 판이 오른 relay 에
/// 묵은 알림이 나가지 않게). 쥔 것이 없으면 `None`.
fn trouble_frame(
    pending: &std::sync::atomic::AtomicBool,
    own: bool,
    trouble: bool,
) -> Option<String> {
    held_alert_frame(pending, own, trouble, "trouble")
}

/// 쥐고 있던 「내 글이 안 들어감」 알림(#2137)을 낼 프레임 — [`trouble_frame`] 과 같은 규칙, 기능 표시는
/// `own_alert_undelivered`.
fn undelivered_frame(
    pending: &std::sync::atomic::AtomicBool,
    own: bool,
    undelivered: bool,
) -> Option<String> {
    held_alert_frame(pending, own, undelivered, "undelivered")
}

/// 쥐고 있던 「맥 작업 화면에서 기다림」 알림(#2338)을 낼 프레임 — [`trouble_frame`] 과 같은 규칙, 기능 표시는
/// `own_alert_waiting`.
fn waiting_frame(
    pending: &std::sync::atomic::AtomicBool,
    own: bool,
    waiting: bool,
) -> Option<String> {
    held_alert_frame(pending, own, waiting, "waiting")
}

/// 쥐고 있던 「맥 켜짐」 알림(#2450 ⑤, `kind` mac_back_sent·mac_back_launch)을 낼 프레임 — [`trouble_frame`] 과 같은 규칙,
/// 기능 표시는 `own_alert_mac_back`(두 종류가 한 표시).
fn mac_back_frame(
    pending: &std::sync::atomic::AtomicBool,
    own: bool,
    mac_back: bool,
    kind: &str,
) -> Option<String> {
    held_alert_frame(pending, own, mac_back, kind)
}

/// 쥔 알림 하나를 낼 프레임: 쥔 것이 있고 relay 가 `own` 과 그 종류를 다 알릴 때만. 어느 쪽이든 쥔 것은 내린다.
fn held_alert_frame(
    pending: &std::sync::atomic::AtomicBool,
    own: bool,
    knows: bool,
    kind: &str,
) -> Option<String> {
    if !pending.swap(false, std::sync::atomic::Ordering::SeqCst) || !own || !knows {
        return None;
    }
    Some(json!({"t": "own_alert", "kind": kind}).to_string())
}

/// 끊긴 사이 쌓인 '승인 기다림'을 다시 붙은 뒤 보낼 상한(설계 #886 리뷰).
const ALERT_KEEP: Duration = Duration::from_secs(120);

/// 다시 붙을 때 버리는 흘림 가운데 '승인 기다림'이 [`ALERT_KEEP`] 안에 있었으면 참(가장 늦은 것 하나로 — 여럿이어도 하나).
fn late_alert(drained: impl IntoIterator<Item = OwnOut>, now: Instant) -> bool {
    drained
        .into_iter()
        .filter_map(|o| match o {
            OwnOut::Alert(at) => Some(at),
            OwnOut::Paced
            | OwnOut::UsageAlert
            | OwnOut::Trouble
            | OwnOut::Undelivered
            | OwnOut::Waiting
            | OwnOut::MacBackSent
            | OwnOut::MacBackLaunch
            | OwnOut::Live(_) => None,
        })
        .max()
        .is_some_and(|at| now.saturating_duration_since(at) < ALERT_KEEP)
}

/// own_stream 한 프레임을 잠근다(#870) — self 그룹 지금 epoch 의 짝 키. self 그룹이 없거나 평문이 크면 `None`(버림).
fn own_stream_frame(s: &Shared, my_device: &str, o: &OwnStreamOut) -> Option<String> {
    use base64::Engine as _;
    let m = s.mls.as_deref()?;
    let Some(g) = crate::mls_conn::load(m, &crate::mls::self_group_id(&s.config.user)) else {
        tracing::warn!("own_stream: self 그룹 없음 — 버림");
        return None;
    };
    let epoch = g.epoch().as_u64();
    let (base, seq) = {
        let mut k = crate::mls::stream_keys(&m.provider, &g);
        let base = *k.bases.get(epoch)?;
        let seq = k
            .seq
            .get_or_insert_with(|| {
                let saved = s.store.own_stream_seq().ok().flatten();
                crate::own_stream::Seq::start(saved, u64::try_from(s.clock.now().0).unwrap_or(0))
            })
            .take();
        (base, seq)
    };
    let mut nonce = [0u8; 24];
    s.rng.try_fill(&mut nonce).ok()?;
    let data = crate::own_stream::seal(&base, my_device, &o.to_device, epoch, seq, nonce, &o.data)?;
    if o.checkpoint {
        let _ = s.store.set_own_stream_seq(seq);
    }
    Some(
        serde_json::json!({
            "t": "own_stream",
            "to_device": o.to_device,
            "epoch": epoch,
            "seq": seq,
            "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data),
        })
        .to_string(),
    )
}

/// 받은 own_stream 을 푼다(#870) — 쥔 epoch(지금·앞) 의 짝 키로 풀고, 풀린 뒤에만 재생 창을 센다(위조가 창을 먹지 않게).
fn own_stream_in(
    s: &Shared,
    my_device: &str,
    n: &lodelai_protocol::generated::ws::OwnStreamNotice,
) -> Option<Inbound> {
    use base64::Engine as _;
    let from = n.from_device.to_string();
    if from == my_device {
        return None;
    }
    // #870: 확인 끝난 내 기기(self 그룹 잎 자격과 같은 판정)가 보낸 것만 — 잎이면 누구나 키를 뽑으니 거름은 키가 아니라 이것.
    // 디렉터리 전이면 모름 = 거짓(흘림이라 다음 keyframe·own_sync 로 잇는다).
    if !crate::mls_rules::roots_in(&dir_view(s), &s.config.user)
        .eligible
        .contains(&from)
    {
        tracing::debug!("own_stream: 확인 안 된 기기에서 와 버림");
        return None;
    }
    let m = s.mls.as_deref()?;
    let g = crate::mls_conn::load(m, &crate::mls::self_group_id(&s.config.user))?;
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(n.data.as_str())
        .ok()?;
    let mut k = crate::mls::stream_keys(&m.provider, &g);
    let base = *k.bases.get(n.epoch)?;
    let plain = crate::own_stream::open(&base, &from, my_device, n.epoch, n.seq, &data)?;
    if !k.windows.accept(&from, n.epoch, n.seq) {
        return None;
    }
    Some(Inbound::OwnStream {
        from_device: from,
        data: plain,
    })
}

/// 제어 요청의 응답을 기다리며 큐를 멈추는 최대 시간(#339). 지나면 대기를 비우고 큐를 다시 보낸다.
const CONTROL_WAIT: Duration = Duration::from_secs(10);
/// `device.name` 의 답(내 디렉터리 갱신 또는 ref 없는 오류)을 기다리는 상한. 그동안 관리 요청을 꺼내지 않는다 — 상한 뒤
/// 늦게 온 ref 없는 오류가 관리 요청의 답으로 읽히지 않게 [`CONTROL_WAIT`] 보다 길게(계약 8cd7072c).
const NAME_WAIT: Duration = Duration::from_secs(15);

/// 응답이 ref 없이 오는 제어 요청(#339·#355). 보내는 동안은 큐를 멈추고 하나씩만 보낸다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// 같은 사용자의 다른 기기 끊기(`proof` 를 실음 — 묶음 22 §12-11 ⓐ), 또는 조직 관리자가 같은 조직 사람의 기기 끊기
    /// (증명 없음 — relay 는 서명자가 같은 사용자일 때만 받는다).
    RevokeDevice {
        device_id: String,
        proof: Option<Value>,
    },
    OrgRename(String),
    /// 조직 고유색(`org.update{color}`) — `Some("#rrggbb")` 정함, `None` 지움(자동 색으로).
    OrgColor(Option<String>),
    /// #845 둘째 ② 조직 밖 연락 막기(`org.update{external}`) — 참 = `"closed"`, 거짓 = `null`(끔).
    OrgExternal(bool),
    TeamCreate(String),
    TeamRename {
        id: String,
        name: String,
    },
    TeamDelete(String),
    InviteCreate(Option<String>),
    /// 관리자 주기·빼기(묶음 5).
    SetAdmin {
        user: String,
        admin: bool,
    },
    /// 내보내기(묶음 5).
    MemberRemove(String),
    /// 관리자 폐기(#737): 같은 조직 다른 사람의 메일 확인 끊기 대상 기기.
    MemberRevokeDevice {
        user: String,
        device_id: String,
    },
    /// 서버 상태 조회(묶음 5).
    ServerStatus,
    /// #877 조직 나가기(`org.leave` — 개인 공간으로 옮김). 성공 답은 따로 없고 `error{org_changed}` 뒤 닫힘, 거절은 ref 없는
    /// `last_admin`·`protocol`·`device_unconfirmed`.
    OrgLeave,
    /// 디렉터리를 다시 달라고 한다(`directory.list` — #1516 쥔 것을 푼 뒤). 답 프레임은 디렉터리라 보내자마자 끝.
    DirectoryList,
    /// 메일 확인 끊기 걸기·취소·막기(#577 §4).
    Recover,
    RecoverCancel,
    RecoverBlock,
    /// 모바일 검증: 이 기기의 푸시 토큰 등록(`push.register`). 다른 관리 요청과 달리 답이 `req` 로 맞춰 온다(`push.ok{req}`·
    /// `error{ref: req}`).
    PushRegister {
        req: String,
        platform: &'static str,
        env: &'static str,
        token: String,
        app_id: String,
        /// #845 §7-55 끈 알림 갈래(`push_prefs` 를 아는 relay 일 때만 싣는다 — 옛 relay 는 모르는 칸을 거절).
        off: Option<Vec<String>>,
    },
    /// #882 실시간 현황 받기(`push.live`) — 늘 지금 상태 전부(없는 토큰 = relay 도 지움). 답 `push.live.ok{req}`·`error{ref: req}`.
    /// relay 가 기능 표시 `own_live` 를 모르면 보내지 않고 [`ControlAnswer::Refused`].
    PushLive {
        req: String,
        on: bool,
        start_token: Option<String>,
        /// (갱신 토큰, 시작 시각 RFC 3339).
        activity: Option<(String, String)>,
        /// #1104 이 휴대폰이 에이전트 줄을 그린다 — relay 가 `own_live_items` 를 알 때만 싣는다.
        items: bool,
        /// #1749 이 휴대폰이 폴더 신뢰·시작 확인(start·trust)을 그린다 — relay 가 `own_live_waits` 를 알 때만 싣는다.
        waits: bool,
        /// #2325 이 휴대폰이 작업 화면 확인 기다림(dialog)을 그린다 — relay 가 `own_live_dialog` 를 알 때만 싣는다.
        dialog: bool,
    },
    /// #845 연락처 프레임(`link.*`). `req` 가 있으면(`link.request`) `link.sent{req}`·`error{ref: req}` 를 기다리고, 없으면 답
    /// 프레임이 없는 것이라 보내자마자 끝(결과는 directory.update).
    Link {
        frame: Value,
        req: Option<String>,
    },
}

impl Control {
    fn frame(&self) -> Value {
        match self {
            Self::RevokeDevice { device_id, proof } => match proof {
                Some(p) => json!({"t": "device.revoke", "device_id": device_id, "proof": p}),
                None => json!({"t": "device.revoke", "device_id": device_id}),
            },
            Self::OrgRename(name) => json!({"t": "org.update", "name": name}),
            Self::OrgColor(color) => json!({"t": "org.update", "color": color}),
            Self::OrgExternal(closed) => {
                json!({"t": "org.update", "external": closed.then_some("closed")})
            }
            Self::TeamCreate(name) => json!({"t": "team.create", "name": name}),
            Self::TeamRename { id, name } => json!({"t": "team.update", "id": id, "name": name}),
            Self::TeamDelete(id) => json!({"t": "team.delete", "id": id}),
            Self::InviteCreate(email) => match email {
                Some(e) => json!({"t": "invite.create", "email": e}),
                None => json!({"t": "invite.create"}),
            },
            Self::SetAdmin { user, admin } => {
                json!({"t": "org.admin", "user": user, "admin": admin})
            }
            Self::MemberRemove(user) => json!({"t": "member.remove", "user": user}),
            Self::MemberRevokeDevice { user, device_id } => {
                json!({"t": "member.revoke_device", "user": user, "device_id": device_id})
            }
            Self::ServerStatus => json!({"t": "server.status"}),
            Self::OrgLeave => json!({"t": "org.leave"}),
            Self::Recover => json!({"t": "device.recover"}),
            Self::RecoverCancel => json!({"t": "device.recover_cancel"}),
            Self::RecoverBlock => json!({"t": "device.recover_block"}),
            Self::PushLive {
                req,
                on,
                start_token,
                activity,
                items,
                waits,
                dialog,
            } => {
                let mut f = json!({"t": "push.live", "req": req, "on": on});
                if *items {
                    f["items"] = json!(true);
                }
                if *waits {
                    f["waits"] = json!(true);
                }
                if *dialog {
                    f["dialog"] = json!(true);
                }
                if let Some(t) = start_token {
                    f["start_token"] = json!(t);
                }
                if let Some((token, started)) = activity {
                    f["activity"] = json!({"token": token, "started": started});
                }
                f
            }
            Self::PushRegister {
                req,
                platform,
                env,
                token,
                app_id,
                off,
            } => {
                let mut f = json!({
                    "t": "push.register",
                    "req": req,
                    "platform": platform,
                    "env": env,
                    "token": token,
                    "app_id": app_id,
                });
                if let Some(off) = off {
                    f["off"] = json!(off);
                }
                f
            }
            Self::Link { frame, .. } => frame.clone(),
            Self::DirectoryList => json!({"t": "directory.list"}),
        }
    }
}

/// ref 없는 `error{internal}` 이 기다리는 이 관리 요청의 것인가 — relay 는 관리 요청 갈래의 내부 오류 `message` 에 요청 종류
/// (`device.revoke` 등)를 싣는다. 다른 프레임의 내부 오류(`internal`·`groups.list` …)를 걸린 요청의 실패로 보지 않는다
/// (실제로 된 폐기를 Unreachable 로 보이지 않게 — 설계 #839 조건 ②).
/// ref 없는 `error` 를 걸려 있는 제어 요청(`pending`)의 답으로 읽는다 — 그 요청이 받을 수 있는 거절만. `device_unconfirmed` 는 #737
/// 관리자 동작에만 — 그 밖의 대기 요청(push_register·recover 등)에 붙이면 다른 막힌 프레임의 거절을 제 답으로 받는다(#888 승인 전
/// 휴대폰 push_register 간헐 not_allowed).
fn ref_less_answer(
    code: Option<&str>,
    pending: Option<&Control>,
    frame: &Value,
) -> Option<ControlAnswer> {
    match code {
        Some("too_early") => Some(ControlAnswer::TooEarly),
        Some("protocol") => Some(ControlAnswer::Refused),
        Some("name_taken") => Some(ControlAnswer::NameTaken),
        Some("last_admin") => Some(ControlAnswer::LastAdmin),
        Some("device_unconfirmed") if pending.is_some_and(unconfirmed_answerable) => {
            Some(ControlAnswer::DeviceUnconfirmed)
        }
        Some("internal") if pending.is_some_and(|c| internal_for(c, frame)) => {
            Some(ControlAnswer::Internal)
        }
        Some("rate_limited") if pending.is_some_and(|c| matches!(c, Control::InviteCreate(_))) => {
            Some(ControlAnswer::RateLimited)
        }
        _ => None,
    }
}

/// ref 없는 `device_unconfirmed` 를 제 답으로 받는 요청 — relay 가 승인 전 기기의 거절을 ref 없이 보내는 프레임(선 상수
/// `UNCONFIRMED_REF_LESS_FRAMES`, relay 와 같이 읽는다). 그 밖(push.register·device.recover 등)은 ref 맞는 답만.
fn unconfirmed_answerable(c: &Control) -> bool {
    c.frame()["t"]
        .as_str()
        .is_some_and(|t| lodelai_protocol::constants::UNCONFIRMED_REF_LESS_FRAMES.contains(&t))
}

/// #737 관리자 동작(조직·팀·관리자·멤버 빼기·남의 기기 끊기) — relay 가 승인 전 기기의 이 요청을 ref 없는 `device_unconfirmed` 로
/// 거절한다.
fn admin_control(c: &Control) -> bool {
    matches!(
        c,
        Control::OrgRename(_)
            | Control::OrgColor(_)
            | Control::OrgExternal(_)
            | Control::TeamCreate(_)
            | Control::TeamRename { .. }
            | Control::TeamDelete(_)
            | Control::SetAdmin { .. }
            | Control::MemberRemove(_)
            | Control::MemberRevokeDevice { .. }
    )
}

fn internal_for(c: &Control, frame: &Value) -> bool {
    let kind = c.frame();
    frame.get("message").and_then(Value::as_str).is_some() && frame.get("message") == kind.get("t")
}

/// 제어 요청의 relay 응답.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlAnswer {
    /// 끊었다(`device.revoked{device_id}`) 또는 관리자 동작이 반영됐다(뒤따른 `directory.update`).
    Done,
    /// #845 `link.sent` — `unknown` 이면 그런 아이디가 없다.
    LinkSent { unknown: bool },
    /// #845 연락 요청 한도(`error{ref, code: rate_limited, until?}`) — 다시 되는 때(RFC 3339, relay 값 그대로).
    LinkLimited { until: Option<String> },
    /// #845 ④ 내 초대 링크(`contact_link{req, token}`).
    ContactLink { token: String },
    /// #845 §7-23 초대 링크 미리보기(`contact_link.preview{req, name?, look?, mine?, gone?}` — `t`·`req` 뺀 나머지).
    LinkPreview(Value),
    /// #845 §7-46 조직 옮기기 답(`org.code.check`·`org.join`·`org.create` — `t`·`req` 뺀 나머지).
    LinkFrame(Value),
    /// 초대 토큰(`invite.created`).
    Invite { token: String, expires_at: String },
    /// 나중 기기가 먼저 기기를 등록 24시간 전에 끊으려 했다(`error{too_early}`).
    TooEarly,
    /// 거절(`error{protocol}` — 남의 기기·모르는 id·관리자 아님·이름 규칙 밖).
    Refused,
    /// 초대 발급 상한(`error{rate_limited}`, 연결은 유지).
    RateLimited,
    /// 팀 이름이 겹친다(`error{name_taken}`, #355).
    NameTaken,
    /// 관리자가 0명이 된다(`error{last_admin}`, 묶음 5).
    LastAdmin,
    /// 확인 안 된(잎 자격 없는) 기기의 관리자 동작(`error{device_unconfirmed}`, #737).
    DeviceUnconfirmed,
    /// `server.status` 응답(묶음 5) — 모양 검사는 호출자.
    Status(Box<Value>),
    /// 메일 확인 끊기 거절(#577 `error{recover_refused, reason, until?}`).
    RecoverRefused {
        reason: String,
        until: Option<String>,
    },
    /// 푸시 등록이 받아졌다(`push.ok{req, salt, key}` — base64url 그대로, 모양 검사는 호출자).
    Push { salt: String, key: String },
    /// relay 가 처리하지 못했다(`error{internal}`) — 결과를 모른다. 호출자에겐 [`crate::Error::Unreachable`](다시 시도).
    Internal,
}

/// 한 번의 연결이 끝난 이유.
#[derive(Debug)]
/// blob 칸을 받아 채운 뒤 할 일(§5c).
pub enum BlobJob {
    /// 받은 group Handshake — 채워서 평소 deliver 로.
    Deliver {
        message: Value,
        held: bool,
        group_seq: Option<u64>,
    },
    /// 다시 들어가기의 `group_info` 프레임 — 채워서 external commit.
    GroupInfo { seq: i64, frame: Value },
}

enum End {
    Shutdown,
    /// 인증 성공 뒤 끊김 → 백오프를 처음부터.
    AfterReady,
    /// 인증 전 실패.
    BeforeReady,
    /// relay 가 hello 를 거절했다(challenge 전) — 물러섬은 [`End::BeforeReady`] 와 같고, 인증 거절 연속 수만 0 으로(#1171).
    HelloRejected,
    /// relay 가 서명(auth)을 거절했다 — 연달아 오면 「서버가 이 기기를 받지 않음」으로 본다(#1171, [`Rejects`]).
    AuthRejected,
    RateLimited,
    /// 이 기기가 폐기됐다 — 다시 접속하지 않는다.
    Revoked,
    /// 판이 맞지 않는다(묶음 26 §6).
    Version(crate::VersionMismatch),
    /// 101 헤더 없이 내 판으로 보낸 hello 를 relay 가 version_unsupported{max} 로 거절했다(터널 뒤 옛 relay) — max 를 주소별로
    /// 기억했으니 물러섬 없이 곧바로 그 판으로 한 번 다시 붙는다([`step_down_to`]).
    StepDown,
    /// 계정이 멈췄다(#845 `account_suspended`) — 기한(RFC 3339)이 있으면 그때, 없으면 `suspend_retry` 뒤 다시 붙어 본다.
    Suspended(Option<String>),
    /// 조직이 바뀌었다(#845 ④ `org_changed`) — 물러섬 없이 곧바로 한 번 다시 붙는다.
    OrgChanged,
    /// 보낸 `send` 에 답이 없거나 relay 가 internal 로 답했다(#537) — 다시 접속해 같은 msg_id 를 다시 보낸다. 백오프는 인증 전
    /// 실패처럼 두 배씩(연달아도 빠른 끊김을 되풀이하지 않게).
    Unanswered,
    /// #870 맥이 잠든다 — `sleep` 으로 닫았다. 깰 때까지 다시 붙지 않는다.
    Asleep,
}

/// #1033: 붙어 있던 연결이 끊긴 직후 이만큼은 물러섬 상한을 [`FAST_RETRY_CAP`] 로 — relay 가 곧 돌아오면 몇 초 안에 다시 붙는다.
/// 그 뒤는 `backoff_max` 까지 두 배씩(오래 죽은 relay 를 두드리지 않게).
pub const FAST_RETRIES: u32 = 8;
pub const FAST_RETRY_CAP: Duration = Duration::from_secs(2);

/// 다음 다시 붙기까지 기다릴 시간 — 두 배씩 늘리되, 붙어 있던 연결이 끊긴 직후 [`FAST_RETRIES`] 번은 [`FAST_RETRY_CAP`] 까지만.
fn retry_wait(backoff: &mut Duration, since_ready: &mut u32, max: Duration) -> Duration {
    *since_ready = since_ready.saturating_add(1);
    if *since_ready <= FAST_RETRIES {
        let w = (*backoff).min(FAST_RETRY_CAP);
        *backoff = (*backoff * 2).min(FAST_RETRY_CAP.min(max));
        return w;
    }
    // 그 밖은 예전 그대로(지금 값을 기다리고 두 배, 상한 `max`).
    let w = *backoff;
    *backoff = (*backoff * 2).min(max);
    w
}

/// #1171 인증 거절이 연달아 온 수와 첫 거절 때. relay 가 이 기기를 모르거나(데이터 초기화·옛 백업 복원) 서명이 안 맞으면
/// 접속마다 같은 거절이 온다 — 가를 수 없어(기기 존재 열거 방지) 이유는 모른다.
#[derive(Default)]
struct Rejects {
    n: u32,
    first: Option<std::time::Instant>,
    /// 이 연속에서 [`Inbound::AuthRejected`] 를 이미 냈다.
    told: bool,
}

/// 거절로 보는 연속 수(#1171) — 이만큼 + [`crate::Config::reject_grace`] 가 지나야 알린다.
const REJECTS_MIN: u32 = 3;

impl Rejects {
    /// 거절 하나를 센다. 문턱(연속 [`REJECTS_MIN`] 번 + `grace`)을 넘었으면 참.
    fn hit(&mut self, grace: Duration) -> bool {
        self.n = self.n.saturating_add(1);
        let first = *self.first.get_or_insert_with(std::time::Instant::now);
        self.n >= REJECTS_MIN && first.elapsed() >= grace
    }
}

pub async fn run(mut s: Shared) {
    let mut backoff = Duration::from_millis(250);
    let mut rejects = Rejects::default();
    // 등록 전 계정(주인 승인을 기다리는 멤버 기기)의 거절은 「서버가 받지 않음」이 아니다 — 한 번 붙은 뒤부터 센다(#1171).
    let mut counts = s.config.registered;
    // 붙어 있던 연결이 끊긴 뒤 다시 시도한 수(인증 성공이면 0 으로) — 처음 몇 번은 상한을 낮춘다(#1033).
    let mut since_ready: u32 = u32::MAX;
    // 바로 다시 붙기(org_changed)는 한 번만 — 연달아 오면 보통 물러섬으로(relay 가 되풀이해도 빠른 고리가 돌지 않게).
    let mut org_changed_last = false;
    let mut step_down_last = false;
    loop {
        if *s.away.asleep.borrow() && !wait_wake(&mut s).await {
            return;
        }
        let end = connect_once(&mut s).await;
        // 연결이 없으면 대상별 까닭은 없다(그때는 연결 상태가 까닭이다).
        set_send_waits(&s, Vec::new());
        if matches!(
            end,
            End::Shutdown | End::Revoked | End::Version(crate::VersionMismatch::AppOutdated)
        ) || *s.shutdown.borrow()
        {
            return;
        }
        let _ = s.inbound.send(Inbound::Disconnected).await;
        // #1171: relay 가 다른 답을 했으면 연속을 끊는다. 답 없이 끊긴 접속 실패(BeforeReady)는 세지도 지우지도 않는다.
        counts |= matches!(end, End::AfterReady | End::OrgChanged | End::StepDown);
        let rejected = match end {
            End::AuthRejected if counts => rejects.hit(s.config.reject_grace),
            End::AuthRejected | End::BeforeReady => false,
            _ => {
                rejects = Rejects::default();
                false
            }
        };
        if rejected && !rejects.told {
            rejects.told = true;
            tracing::warn!(
                n = rejects.n,
                "relay 가 이 기기의 인증을 거듭 거절 — 다시 붙기를 늦춘다(version_retry 마다)"
            );
            let _ = s.inbound.send(Inbound::AuthRejected).await;
        }
        let wait = match end {
            // 멈추지 않는다 — relay 가 돌아오면 다음 ready 로 스스로 풀린다.
            _ if rejected => s.config.version_retry,
            End::AfterReady => {
                backoff = Duration::from_millis(250);
                since_ready = 0;
                backoff
            }
            End::RateLimited => s.config.backoff_max,
            End::Version(_) => s.config.version_retry,
            End::Suspended(ref until) => suspend_wait(&s, until.as_deref()),
            End::OrgChanged if !org_changed_last => Duration::ZERO,
            End::StepDown if !step_down_last => Duration::ZERO,
            // 맨 위에서 깰 때까지 기다린다.
            End::Asleep => Duration::ZERO,
            _ => retry_wait(&mut backoff, &mut since_ready, s.config.backoff_max),
        };
        org_changed_last = matches!(end, End::OrgChanged);
        step_down_last = matches!(end, End::StepDown);
        let mut asleep = s.away.asleep.subscribe();
        // 사람이 당겨서 새로고침 — 남은 기다림을 건너뛴다. relay 가 늦추라 한 것(rate_limited)은 지킨다.
        let kickable = !matches!(end, End::RateLimited);
        let kick = s.kick.clone();
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = kick.notified(), if kickable => {}
            // 물러서 있는 동안 잠들면 맨 위에서 바로 받아들인다.
            _ = async { asleep.wait_for(|a| *a).await.is_ok() } => {}
            _ = s.shutdown.changed() => return,
        }
    }
}

/// #870 잠듦을 받아들이고(연결 없음) 깰 때까지 기다린다 — 깸([`crate::RelayClient::wake`]) 또는 깨어 있는 시간
/// [`ASLEEP_MAX`]. 멈추라 하면 false.
async fn wait_wake(s: &mut Shared) -> bool {
    s.away.slept.send_replace(true);
    let mut asleep = s.away.asleep.subscribe();
    let woke = tokio::select! {
        r = tokio::time::timeout(ASLEEP_MAX, async { asleep.wait_for(|a| !*a).await.is_ok() }) => {
            if r.is_err() {
                tracing::info!("잠듦 뒤 깸 알림 없이 깨어 있는 시간이 지남 — 다시 붙는다");
            }
            true
        }
        _ = s.shutdown.changed() => false,
    };
    s.away.asleep.send_replace(false);
    s.away.slept.send_replace(false);
    woke && !*s.shutdown.borrow()
}

/// 멈춘 계정의 다음 시도까지(#845 §7-13): 기한이 있으면 그때까지를 [`Config::suspend_floor`]·`suspend_retry` 사이로 묶는다 —
/// 며칠 뒤 기한이어도 일찍 풀렸으면 15분 안에 붙고, 내 시계가 앞서 기한이 지난 값이어도 빠른 고리가 돌지 않게. 없으면
/// `suspend_retry`.
fn suspend_wait(s: &Shared, until: Option<&str>) -> Duration {
    let (floor, ceil) = (
        s.config.suspend_floor.min(s.config.suspend_retry),
        s.config.suspend_retry,
    );
    until
        .and_then(|u| lodelai_effects::UnixMillis::parse_rfc3339(u).ok())
        .map_or(ceil, |u| {
            let ms = u64::try_from(u.0 - s.clock.now().0).unwrap_or(0);
            Duration::from_millis(ms).clamp(floor, ceil)
        })
}

/// `error{account_suspended, until?}` 이면 그 기한(읽히는 RFC 3339 만, 없으면 `None`). 아니면 바깥 `None`.
fn suspended_until(frame: &Value) -> Option<Option<String>> {
    (frame.get("t").and_then(Value::as_str) == Some("error")
        && frame.get("code").and_then(Value::as_str) == Some("account_suspended"))
    .then(|| {
        frame
            .get("until")
            .and_then(Value::as_str)
            .filter(|u| lodelai_effects::UnixMillis::parse_rfc3339(u).is_ok())
            .map(str::to_owned)
    })
}

type RawWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// 연결 루프가 이만큼 한 바퀴도 돌지 않으면 ping 을 멈춘다 — relay 가 90초 유휴로 끊고, 다시 붙기로 회복한다(ping 만 따로
/// 돌면 멈춘 루프가 살아 있는 척해 받은 글이 쌓이기만 한다).
const LOOP_STALL: Duration = Duration::from_secs(120);

/// 붙은 뒤의 연결(hosted 11-04 E). 쓰기는 채널 → writer task, 읽기는 연결 루프가 한다. 앱 ping 은 [`ping_loop`] 가 따로
/// 보낸다 — 루프의 갈래 하나가 오래 걸려도(1분 남짓) 30초 ping 이 나가 relay 가 유휴로 끊지 않게. 단 루프가 [`LOOP_STALL`]
/// 안에 돌았을 때만.
struct Ws {
    tx: mpsc::Sender<Message>,
    rx: futures_util::stream::SplitStream<RawWs>,
    base: std::time::Instant,
    /// 루프가 마지막으로 돈 때(`base` 부터 ms).
    beat: Arc<std::sync::atomic::AtomicU64>,
    /// 답(아무 프레임) 없는 첫 ping 을 보낸 때(`base` 부터 ms + 1, 0 = 없음). 받으면 [`Ws::got_frame`] 이 지운다.
    ping_sent: Arc<std::sync::atomic::AtomicU64>,
    /// 답 기한을 잴 ping 수(주기 ping·탐침이 넣기 전에 올리고, 쓰는 task 가 ping 을 쓸 때 하나씩 내린다). 접속 때 KeyPackage
    /// 확인용 ping([`Ws::ping_counted`])은 세지 않는다 — relay 가 100개를 검사하는 동안 기한에 걸리지 않게(예전 그대로).
    to_mark: Arc<std::sync::atomic::AtomicU64>,
    /// 이 연결에서 보낸 앱 ping 수 — 채널에 넣기 **전에** 올린다(ping task·연결 루프 모두). 답 없는 행을 '그 뒤 ping 의 pong 이
    /// 왔다'로 끝낼 때 센다([`Ws::ping_counted`]). 넣기 전에 올리므로 엇갈려도 늦게 끝낼 뿐 일찍 끝내지 않는다.
    pings: Arc<std::sync::atomic::AtomicU64>,
    /// 이 연결에서 받은 pong 수.
    pongs: u64,
    pinger: tokio::task::JoinHandle<()>,
    /// 보내는 task — [`Ws::close_flushed`] 가 닫는 프레임이 나갈 때까지 기다린다.
    writer: tokio::task::JoinHandle<()>,
}

impl Ws {
    fn split(raw: RawWs, ping_every: Duration) -> Self {
        let (sink, rx) = raw.split();
        let (tx, out) = mpsc::channel::<Message>(64);
        let base = std::time::Instant::now();
        let beat = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ping_sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let to_mark = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // 보낼 것이 다 닫히면(Ws 와 ping task 가 끝나면) 닫고 끝난다. ping 은 **실제로 써진 뒤에** 답 기다림을 잰다(#1033 —
        // 느린 망에서 앞의 큰 프레임 뒤에 줄 선 ping 을 넣은 때부터 재면 멀쩡한 연결을 끊는다).
        let writer = tokio::spawn(write_loop(
            sink,
            out,
            base,
            ping_sent.clone(),
            to_mark.clone(),
        ));
        let pings = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let pinger = tokio::spawn(ping_loop(
            tx.clone(),
            base,
            beat.clone(),
            to_mark.clone(),
            pings.clone(),
            ping_every,
            LOOP_STALL,
        ));
        Self {
            tx,
            rx,
            base,
            beat,
            ping_sent,
            to_mark,
            pings,
            pongs: 0,
            pinger,
            writer,
        }
    }

    /// 루프가 한 바퀴 돌았다.
    fn beat(&self) {
        self.beat
            .store(ms_since(self.base), std::sync::atomic::Ordering::Relaxed);
    }

    async fn close(&mut self, _: Option<std::convert::Infallible>) {
        let _ = self.tx.send(Message::Close(None)).await;
    }

    /// #870 닫는 이유를 실어 닫고, 그 프레임이 실제로 나갈 때까지(상한 [`CLOSE_FLUSH`]) 기다린다 — 잠들기·앱 종료 직전이라
    /// 넣어 두기만 하면 프로세스가 먼저 멈춘다.
    ///
    /// 닫는 프레임을 보낸 뒤에는 relay 가 닫을 때까지 받은 것을 읽어 버린다. 안 읽은 프레임(디렉터리 등)이 남은 채 소켓을
    /// 놓으면 OS 가 RST 를 보내고, relay 는 닫는 프레임을 읽기 전에 연결 오류를 받아 이유(sleep·quit)를 잃는다(11-10 전체
    /// 검사에서 `잠들면_sleep…` 가 이 경주로 실패 — relay 로그에 이유 없는 닫힘).
    async fn close_flushed(&mut self, reason: Option<&'static str>) {
        self.pinger.abort();
        let _ = self.tx.send(close_message(reason)).await;
        let (writer, rx) = (&mut self.writer, &mut self.rx);
        let _ = tokio::time::timeout(CLOSE_FLUSH, async {
            let _ = writer.await;
            while let Some(Ok(m)) = rx.next().await {
                if matches!(m, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
    }

    /// 앱 ping 하나를 보내고 그 번호(이 연결에서 몇 번째 ping 인가)를 돌려준다 — pong 을 그만큼 받으면 이 ping 앞에 보낸 것은
    /// relay 가 처리했다(relay 는 받은 순서대로 처리한다).
    async fn ping_counted(&mut self) -> Option<u64> {
        let n = self.pings.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        send_text(self, PING_FRAME.to_owned()).await.then_some(n)
    }

    /// #1033 즉시 탐침: 답 기다리는 ping 이 없으면 하나 보낸다(있으면 그 기한을 그대로 — 밀지 않음). 보내기 실패면 false.
    async fn probe(&mut self) -> bool {
        if self.ping_sent.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            return true;
        }
        self.to_mark
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.ping_counted().await.is_some()
    }

    /// 무엇이든 받았다 — 답 없는 ping 기록을 지운다.
    fn got_frame(&self) {
        self.ping_sent
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// 답 없는 첫 ping 뒤 `wait` 안에 아무것도 오지 않았다(멈춘 relay 를 빨리 알아챔).
    fn pong_overdue(&self, wait: Duration) -> bool {
        let sent = self.ping_sent.load(std::sync::atomic::Ordering::Relaxed);
        sent != 0 && (self.base + Duration::from_millis(sent - 1)).elapsed() >= wait
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        // ping task 가 보낼 것을 쥐고 있어 writer 가 끝나지 않는다 — 먼저 끝낸다.
        self.pinger.abort();
    }
}

fn ms_since(base: std::time::Instant) -> u64 {
    u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// [`Ws`] 의 앱 ping(`every` 마다). 루프가 `stall`([`LOOP_STALL`]) 넘게 돌지 않았으면 보내지 않고 warn 한 줄.
/// 보내는 task: 채널에서 꺼내 소켓에 쓴다. 기한을 잴 ping(`marks` 로 센 것)은 **꺼낸 순간·쓰기 앞에** 답 기다림 표시를 세운다
/// (#1033 — 채널에 줄 선 시간은 빠지고, 받는 루프가 pong 을 읽어 표시를 지우는 것보다 늘 먼저 선다. 쓰기 뒤에 세우면 답을 이미
/// 받은 ping 에 '답 없음' 이 남아 멀쩡한 연결을 끊었다). 닫는 프레임을 쓰거나 쓰기가 실패하면 끝낸다.
async fn write_loop<S>(
    mut sink: S,
    mut out: mpsc::Receiver<Message>,
    base: std::time::Instant,
    marked: Arc<std::sync::atomic::AtomicU64>,
    marks: Arc<std::sync::atomic::AtomicU64>,
) where
    S: futures_util::Sink<Message> + Unpin,
{
    while let Some(m) = out.recv().await {
        let close = matches!(m, Message::Close(_));
        let ping = matches!(&m, Message::Text(t) if t.as_str() == PING_FRAME)
            && marks
                .fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |n| n.checked_sub(1),
                )
                .is_ok();
        if ping {
            // 답 없는 첫 ping 때만 남긴다(뒤 ping 이 기한을 밀지 않게).
            let _ = marked.compare_exchange(
                0,
                ms_since(base) + 1,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        if sink.send(m).await.is_err() || close {
            break;
        }
    }
    let _ = sink.close().await;
}

/// 앱 ping 프레임 — 쓰는 task 가 이 글자로 ping 을 알아보고 써진 때부터 답을 기다린다([`Ws::pong_overdue`]).
const PING_FRAME: &str = r#"{"t":"ping"}"#;

async fn ping_loop(
    tx: mpsc::Sender<Message>,
    base: std::time::Instant,
    beat: Arc<std::sync::atomic::AtomicU64>,
    to_mark: Arc<std::sync::atomic::AtomicU64>,
    pings: Arc<std::sync::atomic::AtomicU64>,
    every: Duration,
    stall: Duration,
) {
    let mut iv = tokio::time::interval(every);
    iv.tick().await; // 첫 틱은 즉시 — 버린다
    let mut stalled = false;
    loop {
        iv.tick().await;
        let now = ms_since(base);
        let idle = now.saturating_sub(beat.load(std::sync::atomic::Ordering::Relaxed));
        if Duration::from_millis(idle) > stall {
            if !stalled {
                tracing::warn!(
                    ms = idle,
                    "연결 루프가 멈춤 — ping 을 멈춰 relay 가 끊게 둔다"
                );
                stalled = true;
            }
            continue;
        }
        stalled = false;
        pings.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        to_mark.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ping = Message::Text(PING_FRAME.into());
        if tx.send(ping).await.is_err() {
            return;
        }
    }
}

/// 받은 텍스트 프레임 하나(JSON). 연결이 끝났으면 `None`.
async fn recv_json<S>(ws: &mut S) -> Option<Value>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match ws.next().await? {
            Ok(Message::Text(t)) => return serde_json::from_str(t.as_str()).ok(),
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
            Ok(Message::Binary(_)) => return None,
            Ok(Message::Close(_)) | Err(_) => return None,
        }
    }
}

async fn send_text(ws: &mut Ws, text: String) -> bool {
    ws.tx.send(Message::Text(text.into())).await.is_ok()
}

/// 흘림 줄(#1042). 잠금이 독이 들었어도 줄은 쓴다(값만 든 표).
fn own_pace(s: &Shared) -> std::sync::MutexGuard<'_, crate::own_pace::Pacer> {
    s.own_pace
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 흘림 줄에서 지금 예산 안의 것을 꺼내 봉인해 보낸다(#1042). 소켓 쓰기가 실패하면 `false`.
async fn send_paced(ws: &mut Ws, s: &Shared, my_device: &str) -> bool {
    let out = own_pace(s).ready(std::time::Instant::now());
    for o in &out {
        if let Some(f) = own_stream_frame(s, my_device, o) {
            if !send_text(ws, f).await {
                return false;
            }
        }
    }
    true
}

/// 붙기 전(handshake·키로 끊기)의 보내기.
async fn send_raw(ws: &mut RawWs, text: String) -> bool {
    ws.send(Message::Text(text.into())).await.is_ok()
}

/// 접속·인증 결과.
enum Handshake {
    Ready(Value),
    /// 이 기기가 계정에서 끊겼다(`error{device_revoked, by?}`, #339·묶음 5).
    Revoked(crate::RemovedBy, Option<String>),
    /// 판이 맞지 않는다(`error{version_unsupported}`, 묶음 26 §6).
    Version(crate::VersionMismatch, Option<u32>),
    /// 운영자가 이 계정을 멈췄다(`error{account_suspended, until?}`, #845) — 인증 뒤 ready 대신 온다.
    Suspended(Option<String>),
    /// hello 를 거절(`error{protocol|auth}`, challenge 전) — 8 전 relay 의 판 불일치일 수 있다(묶음 22 §12-28 ②). 8 전 relay
    /// 는 스키마가 hello `v` 를 자기 판 하나로 묶어, 판이 다른 hello 를 challenge 대신 이 오류로 끊는다(#552).
    HelloRejected,
    /// 서명(auth)을 거절(같은 오류, challenge 뒤) — 모르는 기기·사용자 불일치·서명 실패가 모두 이 한 줄이다(#1171).
    AuthRejected,
}

/// `error{version_unsupported, min, max}` 이면 내 판과 견준 결과. min·max 가 없거나 숫자가 아니면 앱 쪽 업데이트로 푼다.
/// 내 판이 그 사이면(relay 가 모순) 판 문제로 보지 않는다 — 보통 재접속으로.
fn version_mismatch(frame: &Value, mine: u32) -> Option<(crate::VersionMismatch, Option<u32>)> {
    use crate::VersionMismatch as M;
    if frame.get("t").and_then(Value::as_str) != Some("error")
        || frame.get("code").and_then(Value::as_str) != Some("version_unsupported")
    {
        return None;
    }
    let v = u64::from(mine);
    let max = frame.get("max").and_then(Value::as_u64);
    let m = match (frame.get("min").and_then(Value::as_u64), max) {
        (Some(min), Some(_)) if v < min => M::AppOutdated,
        (Some(_), Some(max)) if v > max => M::ServerOutdated,
        (Some(_), Some(_)) => return None,
        _ => M::AppOutdated,
    };
    Some((m, max.and_then(|m| u32::try_from(m).ok())))
}

/// 접속·인증. 성공하면 `ready` 프레임, 폐기된 기기면 [`Handshake::Revoked`].
/// hello 의 덧칸(켜는 것만 싣는다 — 옛 relay 는 hello 의 모르는 칸을 error{protocol} 로 거절한다).
#[derive(Debug, Clone, Copy, Default)]
struct HelloFlags {
    /// 모바일 검증 — 기능 표시 `no_duty` 와 설정이 둘 다.
    no_duty: bool,
    /// #870·#872 내 기기끼리 글 — [`own_known`].
    own: bool,
    /// #874 프로필 꾸밈 — 기능 표시 `look`(relay 는 hello.look 연결에만 디렉터리 look 을 싣는다).
    look: bool,
    /// #845 연락처 — 기능 표시 `contacts`(relay 는 hello.contacts 연결에만 디렉터리 links·link_requests 를 싣는다).
    contacts: bool,
    /// #845 §7-46 조직 옮기기 — 기능 표시 `org_move` 만. hello 에는 싣지 않는다(relay 가 가리는 칸이 없다).
    org_move: bool,
    /// #877 조직 나가기(`org.leave`) — 기능 표시 `org_leave` 만.
    org_leave: bool,
    /// #1161 관리자 내보내기가 개인 공간으로 옮김 — 기능 표시 `member_remove_keeps` 만.
    member_remove_keeps: bool,
    /// #1550 조직 만들기에 코드가 있어야 함 — 기능 표시 `org_create_code` 만.
    org_create_code: bool,
    /// 조직 고유색 — 기능 표시 `org_color` 만.
    org_color: bool,
    /// #1479 뒤늦은 폐기 증명 — 기능 표시 `late_revoke_proof`(relay 는 hello.late_proof 연결에만 디렉터리 내 항목의
    /// unproved_revocations 를 싣는다).
    late_proof: bool,
    /// #1546 밀린 것을 다 내보낸 뒤 `backlog_done` 한 프레임을 받는다 — 기능 표시 `backlog_done` 만.
    backlog_done: bool,
    /// #845 둘째 — 기능 표시 `lists`.
    lists: bool,
    /// A6 차단 풀기(`link.unblock`) — 기능 표시 `link_unblock` 만.
    link_unblock: bool,
    /// #1977 들어가는 중 그룹 초대 거절(`group.invite.answer` decline) — 기능 표시 `group_invite_cancel` 만.
    group_invite_cancel: bool,
    /// #1470 반응 글의 깨울 사람 칸(`wake`) — 기능 표시 `push_wake` 만.
    push_wake: bool,
    /// #923 같은 조직 사람 막기(`link.block`)·디렉터리 `blocked` — 기능 표시 `link_block`(relay 는 hello.blocks 연결에만
    /// 디렉터리 blocked 를 싣는다).
    link_block: bool,
    /// #923 신고(`report`) — 기능 표시 `report` 만(hello 칸 없음).
    report: bool,
    /// #845 둘째 — 기능 표시 `org_external`.
    org_external: bool,
    /// #845 둘째 — 기능 표시 `org_external_preview`.
    org_external_preview: bool,
    /// #845 §7-56 계정 단위 음소거 — 기능 표시 `mutes`(relay 는 hello.mutes 연결에만 디렉터리 mutes 를 싣는다).
    mutes: bool,
    /// #845 §7-55 알림 갈래 끄기 — 기능 표시 `push_prefs`. hello 칸이 아니라 `push.register.off` 를 실어도 되나만 알린다.
    push_prefs: bool,
    /// 휴대폰 알림을 보낼 수 있는 relay — 기능 표시 `push`(hello 칸 아님, 화면 표시만).
    push: bool,
    /// #890 own_alert 종류 — 기능 표시 `own_alert_kinds`. 있을 때만 `own_alert.kind` 를 싣는다.
    alert_kinds: bool,
    /// #1249 own_alert 종류 trouble — 기능 표시 `own_alert_trouble`. 있을 때만 그 종류를 보낸다.
    alert_trouble: bool,
    /// #1249 hello.own_trouble — 이 앱이 그 푸시 문구를 알고(설정 `own_trouble_push`) relay 가 `own`·`own_alert_trouble` 을 알릴 때.
    own_trouble: bool,
    /// #2137 own_alert 종류 undelivered — 기능 표시 `own_alert_undelivered`. 있을 때만 그 종류를 보낸다.
    alert_undelivered: bool,
    /// #2137 hello.own_undelivered — 이 앱이 그 푸시 문구를 알고(설정 `own_undelivered_push`) relay 가 `own`·
    /// `own_alert_undelivered` 를 알릴 때.
    own_undelivered: bool,
    /// #2338 own_alert 종류 waiting — 기능 표시 `own_alert_waiting`. 있을 때만 그 종류를 보낸다.
    alert_waiting: bool,
    /// #2338 hello.own_waiting — 이 앱이 그 푸시 문구를 알고(설정 `own_waiting_push`) relay 가 `own`·`own_alert_waiting` 을
    /// 알릴 때.
    own_waiting: bool,
    /// #2450 ⑤ own_alert 종류 mac_back_sent·mac_back_launch — 기능 표시 `own_alert_mac_back`. 있을 때만 그 종류를 보낸다.
    alert_mac_back: bool,
    /// #2439 own_control 에 첨부를 실어도 받는 relay — 기능 표시 `own_control_files`.
    own_files: bool,
    /// #2593 hello.own_read — 이 앱 코어가 own_read 를 받고(설정 `own_read`) relay 가 `own`·`own_read` 를 알릴 때.
    own_read: bool,
    /// #2450 ⑤ hello.own_mac_back — 이 앱이 두 푸시 문구를 알고(설정 `own_mac_back_push`) relay 가 `own`·`own_alert_mac_back` 을
    /// 알릴 때.
    own_mac_back: bool,
    /// #882 실시간 현황 — 기능 표시 `own_live`. 있을 때만 `own_live` 를 보낸다.
    live: bool,
    /// #1104 에이전트 줄 — 기능 표시 `own_live_items`. 있을 때만 `own_live.items`·`push.live.items` 를 싣는다.
    live_items: bool,
    /// #1749 맥에서만 답하는 기다림 둘(start·trust) — 기능 표시 `own_live_waits`. 있을 때만 `push.live.waits` 를 싣는다.
    live_waits: bool,
    /// #2325 작업 화면 창 기다림 — 기능 표시 `own_live_dialog`. 있을 때만 `own_live.dialog`·`push.live.dialog` 를 싣는다.
    live_dialog: bool,
    /// #880 계정 단위 대화 고정 — 기능 표시 `pins`(relay 는 hello.pins 연결에만 디렉터리 pins 를 싣는다).
    pins: bool,
    /// #870 맥 잠듦 — 기능 표시 `away`(relay 는 hello.away 연결에만 디렉터리 내 기기 항목 away 를 싣는다).
    away: bool,
    /// #961 다음 차례에 받는 세션 — 기능 표시 `next_turn`(relay 는 hello.next_turn 연결에만 디렉터리에 `live:next_turn` 항목을 싣는다).
    next_turn: bool,
    /// #2229 붙을 때 내 토큰 행이 있나 — 기능 표시 `push_token`(relay 는 hello.push_token 연결에만 ready.push_token 을 싣는다).
    push_token: bool,
    /// #881 지난 대화 옮기기 — 기능 표시 `history_transfer` 만(hello 칸 없음). 없으면 조각 올리기를 `unsupported` 로 거절한다.
    history: bool,
    /// relay 가 101 헤더(`lodelai-protocol: <MIN>-<MAX>`)로 알린 가장 높은 판 — hello.v 를 이보다 높이지 않는다([`hello_v`]).
    relay_max: Option<u32>,
}

/// hello.v: 내 판과 relay 가 받는 가장 높은 판 중 낮은 것 — 판을 올린 새 앱이 옛 relay 에 붙어도 막히지 않게(판 16 앞,
/// 11-10). relay 가 판을 알리지 않으면(헤더를 지우는 터널·아주 옛 relay) 내 판 그대로(예전 동작 —
/// 범위 밖이면 relay 가 version_unsupported 로 알린다).
pub(crate) fn hello_v(mine: u32, relay_max: Option<u32>) -> u32 {
    relay_max.map_or(mine, |max| mine.min(max))
}

/// relay 가 hello 를 version_unsupported{max} 로 거절했을 때 그 판으로 한 번 다시 붙을지(#888 설계 리뷰): max 가 받는 판 안
/// (PROTOCOL_MIN 이상)이고 내 판보다 낮으며, 이번 hello 가 이미 그 판이 아니었을 때(같은 판으로 또 거절되면 고리 — 예전처럼 물러선다).
pub(crate) fn step_down_to(mine: u32, sent_for: Option<u32>, max: u32) -> bool {
    max >= lodelai_protocol::PROTOCOL_MIN && max < mine && hello_v(mine, sent_for) != max
}

fn hello_frame(protocol: u32, device_id: &str, user: &str, f: HelloFlags) -> Value {
    let mut hello = json!({"t": "hello", "v": protocol, "device_id": device_id, "user": user});
    for (key, on) in [
        ("no_duty", f.no_duty),
        ("own", f.own),
        ("look", f.look),
        ("contacts", f.contacts),
        ("mutes", f.mutes),
        ("pins", f.pins),
        ("blocks", f.link_block),
        ("away", f.away),
        ("next_turn", f.next_turn),
        ("own_trouble", f.own_trouble),
        ("own_undelivered", f.own_undelivered),
        ("own_waiting", f.own_waiting),
        ("own_mac_back", f.own_mac_back),
        ("own_read", f.own_read),
        ("late_proof", f.late_proof),
        ("backlog_done", f.backlog_done),
        ("push_token", f.push_token),
    ] {
        if on {
            hello[key] = json!(true);
        }
    }
    hello
}

async fn handshake(c: &Config, ws: &mut RawWs, flags: HelloFlags) -> Option<Handshake> {
    let device_id = c.keys.device_id();
    let hello = hello_frame(
        hello_v(c.protocol, flags.relay_max),
        device_id.as_str(),
        &c.user,
        flags,
    );
    if !send_raw(ws, hello.to_string()).await {
        return None;
    }
    let ch = recv_json(ws).await?;
    if let Some((m, max)) = version_mismatch(&ch, c.protocol) {
        return Some(Handshake::Version(m, max));
    }
    if rejected(&ch) {
        return Some(Handshake::HelloRejected);
    }
    let nonce = ch.get("nonce").and_then(Value::as_str)?;
    let sig = sign_challenge(&c.keys.signing, &c.server_name, device_id.as_str(), nonce).ok()?;
    if !send_raw(ws, json!({"t": "auth", "sig": sig}).to_string()).await {
        return None;
    }
    let ready = recv_json(ws).await?;
    if let Some((m, max)) = version_mismatch(&ready, c.protocol) {
        return Some(Handshake::Version(m, max));
    }
    if ready.get("t").and_then(Value::as_str) == Some("error")
        && ready.get("code").and_then(Value::as_str) == Some("device_revoked")
    {
        return Some(Handshake::Revoked(removed_by(&ready), removed_at(&ready)));
    }
    if let Some(until) = suspended_until(&ready) {
        return Some(Handshake::Suspended(until));
    }
    if rejected(&ready) {
        return Some(Handshake::AuthRejected);
    }
    (ready.get("t").and_then(Value::as_str) == Some("ready")).then_some(Handshake::Ready(ready))
}

/// 폐기 대기 키로 한 번 붙어 자기 폐기(계정 흐름 11-02 — 끊긴 채 이 기기에서만 뺀 기기를 서버에서도 끊는다). 메시지·디렉터리는
/// 다루지 않는다: hello·auth → `device.revoke`(자기 폐기 증명) → `device.revoked` 를 받으면 끝. 이미 끊긴 기기면(`error{device_revoked}`)
/// 성공으로 본다. 전체 `timeout` 안에.
///
/// # Errors
/// 주소 규칙 밖·닿지 않음·시간 초과·판 불일치 [`Error::Unreachable`](다시 해 볼 것), hello·auth 거절(서버가 모르는 기기·사용자 —
/// 다시 해도 같다) [`Error::UnknownDevice`], 운영이 멈춘 계정(서버에 기기가 남아 있다 — 풀린 뒤 다시 해 볼 것, #1095)
/// [`Error::AccountSuspended`], 마지막 관리자 [`Error::LastAdmin`].
pub async fn revoke_with_key(
    ws_url: &str,
    server_name: &str,
    user: &str,
    keys: &lodelai_crypto::DeviceKeys,
    now: lodelai_effects::UnixMillis,
    timeout: Duration,
) -> crate::Result<()> {
    tokio::time::timeout(
        timeout,
        revoke_with_key_once(ws_url, server_name, user, keys, now, None),
    )
    .await
    .unwrap_or(Err(Error::Unreachable))
}

/// #2247 [`revoke_with_key`] 와 같되, 이 기기에서 **이미 버린 키**(폐기 대기)를 위한 길: 마지막 관리자라 relay 가 자기 폐기를
/// 거절하면(`error{last_admin}` — 연결은 그대로) 그 자리에서 `push.unregister` 를 한 번 보내 그 기기의 푸시 토큰 행만 지운다.
/// 기기는 서버 규칙대로 남는다. 둘째 값은 알림 끊기 결과 — 해 보지 않았으면 `None`, `push.ok` 면 `Some(true)`, 거절(알림 없는
/// relay)·끊김·시간 초과면 `Some(false)`. 로그아웃처럼 키를 계속 쓰는 길은 [`revoke_with_key`] 를 쓴다(쓰는 기기의 알림을 끊지 않게).
///
/// # Errors
/// [`revoke_with_key`] 와 같다(마지막 관리자는 알림을 끊었어도 [`Error::LastAdmin`]).
pub async fn revoke_or_unpush_with_key(
    ws_url: &str,
    server_name: &str,
    user: &str,
    keys: &lodelai_crypto::DeviceKeys,
    now: lodelai_effects::UnixMillis,
    timeout: Duration,
) -> (crate::Result<()>, Option<bool>) {
    let mut unpushed = None;
    let r = tokio::time::timeout(
        timeout,
        revoke_with_key_once(ws_url, server_name, user, keys, now, Some(&mut unpushed)),
    )
    .await
    .unwrap_or(Err(Error::Unreachable));
    (r, unpushed)
}

/// 마지막 관리자 거절 뒤 알림 끊기를 기다리는 상한 — 전체 상한 안에서 짧게(답이 없어도 `LastAdmin` 은 돌려준다).
const UNPUSH_WAIT: Duration = Duration::from_secs(5);

async fn revoke_with_key_once(
    ws_url: &str,
    server_name: &str,
    user: &str,
    keys: &lodelai_crypto::DeviceKeys,
    now: lodelai_effects::UnixMillis,
    unpush: Option<&mut Option<bool>>,
) -> crate::Result<()> {
    let target = crate::tls::target(ws_url).map_err(|_| Error::Unreachable)?;
    let connector = target
        .tls
        .then(|| tokio_tungstenite::Connector::Rustls(crate::tls::client_config()));
    let (mut ws, resp) =
        tokio_tungstenite::connect_async_tls_with_config(ws_url, None, false, connector)
            .await
            .map_err(|_| Error::Unreachable)?;
    // #1586: 본 연결과 같은 함수 — 헤더가 지워졌으면 /v1/info 본문.
    let meta = relay_meta(&resp, &target).await;
    let relay_max = meta
        .protocol
        .as_deref()
        .and_then(crate::blobio::protocol_range)
        .map(|(_, max)| max);
    let device_id = keys.device_id();
    let v = hello_v(lodelai_protocol::PROTOCOL_VERSION, relay_max);
    // contacts: relay 는 이 표시가 있는 연결에만 운영 멈춤을 `account_suspended` 로 가르고, 없으면 모르는 기기와 같은 일반
    // 거절을 보낸다(#845 ⑤). 없이 붙으면 멈춘 계정을 '서버에 없음'으로 잘못 보고 서버에 기기를 남긴 채 지운다(#1095).
    // 본 연결과 같은 판정으로 아는 relay 에만 싣는다 — 옛 relay 는 hello 의 모르는 칸을 거절한다(그땐 지금처럼).
    let features = meta.features.as_deref();
    let mut hello = json!({"t": "hello", "v": v, "device_id": device_id.as_str(), "user": user});
    if own_known(crate::blobio::contacts_of(features), relay_max) {
        hello["contacts"] = json!(true);
    }
    if !send_raw(&mut ws, hello.to_string()).await {
        return Err(Error::Unreachable);
    }
    let ch = recv_json(&mut ws).await.ok_or(Error::Unreachable)?;
    if rejected(&ch) {
        return Err(Error::UnknownDevice);
    }
    let nonce = ch
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(Error::Unreachable)?;
    let sig = sign_challenge(&keys.signing, server_name, device_id.as_str(), nonce)
        .map_err(|_| Error::Unreachable)?;
    if !send_raw(&mut ws, json!({"t": "auth", "sig": sig}).to_string()).await {
        return Err(Error::Unreachable);
    }
    let ready = recv_json(&mut ws).await.ok_or(Error::Unreachable)?;
    let code = |f: &Value| f.get("code").and_then(Value::as_str).map(str::to_owned);
    if suspended_until(&ready).is_some() {
        return Err(Error::AccountSuspended);
    }
    match ready.get("t").and_then(Value::as_str) {
        Some("ready") => {}
        Some("error") if code(&ready).as_deref() == Some("device_revoked") => return Ok(()),
        _ if rejected(&ready) => return Err(Error::UnknownDevice),
        _ => return Err(Error::Unreachable),
    }
    let proof = keys::revoke_proof(keys, server_name, device_id.as_str(), now);
    if !send_raw(
        &mut ws,
        json!({"t": "device.revoke", "proof": proof}).to_string(),
    )
    .await
    {
        return Err(Error::Unreachable);
    }
    loop {
        let f = recv_json(&mut ws).await.ok_or(Error::Unreachable)?;
        match f.get("t").and_then(Value::as_str) {
            Some("device.revoked") => {
                let _ = ws.close(None).await;
                return Ok(());
            }
            Some("error") => {
                return match code(&f).as_deref() {
                    Some("device_revoked") => Ok(()),
                    Some("last_admin") => {
                        if let Some(out) = unpush {
                            *out = Some(unpush_here(&mut ws).await);
                        }
                        let _ = ws.close(None).await;
                        Err(Error::LastAdmin)
                    }
                    _ => Err(Error::Unreachable),
                };
            }
            _ => {}
        }
    }
}

/// #2247 붙어 있는 연결에서 `push.unregister` 한 번 — `push.ok` 면 참, 거절·끊김·[`UNPUSH_WAIT`] 초과면 거짓.
async fn unpush_here(ws: &mut RawWs) -> bool {
    const REQ: &str = "unpush";
    if !send_raw(ws, json!({"t": "push.unregister", "req": REQ}).to_string()).await {
        return false;
    }
    tokio::time::timeout(UNPUSH_WAIT, async {
        loop {
            let Some(f) = recv_json(ws).await else {
                return false;
            };
            match f.get("t").and_then(Value::as_str) {
                Some("push.ok") if f.get("req").and_then(Value::as_str) == Some(REQ) => {
                    return true
                }
                Some("error") if f.get("ref").and_then(Value::as_str) == Some(REQ) => return false,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// 옛·지금 relay 모두 hello·서명 실패를 `error{protocol, handshake}` 로 보낸다. message 는 보지 않는다(9978ab1a).
fn rejected(frame: &Value) -> bool {
    frame.get("t").and_then(Value::as_str) == Some("error")
        && matches!(
            frame.get("code").and_then(Value::as_str),
            Some("protocol" | "auth")
        )
}

/// relay 주소 → `/v1/healthz` 에 판 범위 헤더가 있었나(§12-28 ②). 프로세스 동안 기억하고 그 relay 의 `ready` 에 지운다 —
/// 30초·15분 다시 붙기마다 GET 이 붙지 않게.
fn healthz_seen() -> &'static std::sync::Mutex<std::collections::HashMap<String, bool>> {
    static M: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, bool>>> =
        std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// #1586: 이 relay 의 판 범위·켜진 기능 — 붙을 때 이것 하나로 읽는다(본 연결·키로 끊기 둘 다).
#[derive(Debug, Default, PartialEq, Eq)]
struct RelayMeta {
    protocol: Option<String>,
    features: Option<String>,
    /// 101 에 판·기능 헤더가 다 있지 않았고 `/v1/info` 도 못 읽었다 — 앱은 「서버가 기능 정보를 안 보냄」을 보인다. 404(이 길이 없는
    /// 옛 relay)는 아니다 — 그때는 지금처럼 healthz 길([`relay_outdated`]·[`healthz_max`])이 가른다.
    missing: bool,
}

/// 101 헤더 → 판·기능 중 하나라도 없으면 붙을 때 한 번 `GET /v1/info`(5초, 다시 시도 없음) → 404 면 옛 relay(헤더 그대로).
async fn relay_meta<B>(
    resp: &tokio_tungstenite::tungstenite::http::Response<B>,
    t: &crate::tls::Target,
) -> RelayMeta {
    let h = |k: &str| {
        resp.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (protocol, features) = (
        h(crate::blobio::PROTOCOL_HEADER),
        h(crate::blobio::FEATURES_HEADER),
    );
    if protocol.is_some() && features.is_some() {
        return merge_meta(protocol, features, Ok(None));
    }
    let info = crate::blobio::info(t).await;
    match &info {
        Ok(Some(_)) => {
            tracing::info!("101 에 판·기능 헤더가 없어(앞단 프록시) /v1/info 본문으로 읽음")
        }
        Ok(None) => tracing::debug!("101 에 판·기능 헤더 없음, /v1/info 404 — 옛 relay"),
        Err(e) => {
            tracing::warn!(error = %e, "101 에 판·기능 헤더가 없고 /v1/info 도 못 읽음 — 기능을 끈 채로 붙는다")
        }
    }
    merge_meta(protocol, features, info)
}

/// [`relay_meta`] 의 순수 부분: 헤더 값이 있으면 그것, 없는 칸만 `/v1/info` 본문으로.
fn merge_meta(
    protocol: Option<String>,
    features: Option<String>,
    info: std::io::Result<Option<crate::blobio::HealthzHeaders>>,
) -> RelayMeta {
    match info {
        Ok(None) => RelayMeta {
            protocol,
            features,
            missing: false,
        },
        Ok(Some(b)) => RelayMeta {
            protocol: protocol.or(b.protocol),
            features: features.or(b.features),
            missing: false,
        },
        Err(_) => RelayMeta {
            protocol,
            features,
            missing: true,
        },
    }
}

/// 101 에 판 범위 헤더가 없는 relay 가 hello·서명을 거절했을 때: 8 전 relay 인가(§12-28 ②). healthz 에 헤더가 있으면 터널이 101
/// 헤더만 지운 것 — 지금의 auth 처리. healthz 를 못 읽으면 모른다 — 지금의 auth 처리, 기억하지 않는다(다음 시도에 다시 본다).
async fn relay_outdated(url: &str, t: &crate::tls::Target) -> bool {
    let seen = |m: &std::sync::Mutex<std::collections::HashMap<String, bool>>| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url)
            .copied()
    };
    if let Some(has) = seen(healthz_seen()) {
        return !has;
    }
    match crate::blobio::healthz_has_protocol(t).await {
        Ok(has) => {
            healthz_seen()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(url.to_owned(), has);
            !has
        }
        Err(e) => {
            tracing::debug!(error = %e, "healthz 를 읽지 못했다 — 지금의 auth 처리");
            false
        }
    }
}

/// 디렉터리(`directory`·`directory.update`)에서 내 기기(`device_id`)의 칸 하나(`name`·`os` — #490 28 §4·판 15, 내 항목에만 실린다).
fn my_device_field(dir: &Value, me: &str, field: &str) -> Option<String> {
    dir.get("people")?
        .as_array()?
        .iter()
        .filter_map(|p| p.get("devices").and_then(Value::as_array))
        .flatten()
        .find(|d| d.get("device_id").and_then(Value::as_str) == Some(me))?
        .get(field)?
        .as_str()
        .map(str::to_owned)
}

/// 보낼 `device.name`(이름, os): relay 가 `device.name` 을 알고(`ok`), 지금 이름을 다듬은 값이 디렉터리의 내 이름과 다르거나 —
/// relay 가 `device_os` 를 알 때(`os_ok`) — 내 OS 가 디렉터리의 내 os 와 다를 때만. os 는 `os_ok` 일 때만 싣는다.
fn wanted_name(
    s: &Shared,
    ok: bool,
    os_ok: bool,
    dir: &Value,
    me: &str,
) -> Option<(String, Option<String>)> {
    if !ok {
        return None;
    }
    let wanted = s
        .config
        .device_name
        .as_ref()
        .and_then(|f| f())
        .and_then(|n| lodelai_protocol::display_name::device_name_to_send(&n))?;
    let os = s.config.device_os.clone().filter(|_| os_ok);
    let name_differs = my_device_field(dir, me, "name").as_deref() != Some(wanted.as_str());
    let os_differs = os.is_some() && my_device_field(dir, me, "os") != os;
    (name_differs || os_differs).then_some((wanted, os))
}

/// 이 클라이언트가 요구하는 판(`min`)보다 relay 가 받는 가장 높은 판(`max`)이 낮은가. 판을 모르면 막지 않는다.
fn relay_too_old(min: Option<u32>, max: Option<u32>) -> bool {
    matches!((min, max), (Some(min), Some(max)) if max < min)
}

/// relay 가 `device.name` 의 `os` 칸을 아나 — 기능 헤더 `device_os`(터널이 지울 수 있음) 또는 판 [`crate::DEVICE_OS_PROTOCOL`] 이상.
/// 판 16 기능(own·look·contacts)을 아는 relay 인가 — 그 기능 표시가 있거나 판 상한이 [`OWN_CONTROL_PROTOCOL`] 이상(셋은 판
/// 16 에 같이 오른다, 설계 11-07).
///
/// [`OWN_CONTROL_PROTOCOL`]: lodelai_protocol::constants::OWN_CONTROL_PROTOCOL
fn own_known(feature: bool, max: Option<u32>) -> bool {
    feature
        || max.is_some_and(|m| u64::from(m) >= lodelai_protocol::constants::OWN_CONTROL_PROTOCOL)
}

fn os_known(feature: bool, max: Option<u32>) -> bool {
    feature || max.is_some_and(|m| m >= crate::DEVICE_OS_PROTOCOL)
}

/// 보낸 `device.name` 이 디렉터리 내 항목에 실렸나(이름, 실었으면 os 까지).
fn name_landed(dir: &Value, me: &str, sent: &(String, Option<String>)) -> bool {
    my_device_field(dir, me, "name").as_deref() == Some(sent.0.as_str())
        && (sent.1.is_none() || my_device_field(dir, me, "os") == sent.1)
}

/// 101 에 판 범위 헤더가 없는 relay(터널이 지움)의 healthz 판 max(29 §3) — relay 주소마다 기억해 `ready` 마다 GET 이 붙지
/// 않게 한다(#557, [`healthz_seen`] 과 같은 셈). relay 가 올라가면 max 가 바뀌므로 [`HEALTHZ_MAX_TTL`] 이 지나면 다시 본다.
/// 못 읽으면 기억하지 않는다.
fn healthz_max(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, u32)>> {
    static M: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, u32)>>,
    > = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// [`healthz_max`] 를 믿는 시간.
const HEALTHZ_MAX_TTL: Duration = Duration::from_secs(3600);

/// 기억한 healthz 판 max(아직 [`HEALTHZ_MAX_TTL`] 안이면).
fn remembered_max(
    m: &std::collections::HashMap<String, (std::time::Instant, u32)>,
    url: &str,
    now: std::time::Instant,
) -> Option<u32> {
    m.get(url)
        .filter(|(at, _)| now.saturating_duration_since(*at) < HEALTHZ_MAX_TTL)
        .map(|(_, max)| *max)
}

async fn tunneled_relay_max(url: &str, t: &crate::tls::Target) -> Option<u32> {
    let now = std::time::Instant::now();
    let lock = || {
        healthz_max()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some(max) = remembered_max(&lock(), url, now) {
        return Some(max);
    }
    let max = crate::blobio::healthz_headers(t)
        .await
        .ok()
        .and_then(|h| h.protocol_range())
        .map(|(_, max)| max)?;
    lock().insert(url.to_owned(), (now, max));
    Some(max)
}

/// `device.revoked`·`error{device_revoked}` 의 `by`(묶음 5). 없으면(묶음 5 전 relay) 본인 기기.
fn removed_by(frame: &Value) -> crate::RemovedBy {
    match frame.get("by").and_then(Value::as_str) {
        Some("admin") => crate::RemovedBy::Admin,
        Some("left") => crate::RemovedBy::Left,
        Some("recovery") => crate::RemovedBy::Recovery,
        Some("admin_device") => crate::RemovedBy::AdminDevice,
        _ => crate::RemovedBy::Device,
    }
}

/// 끊긴 시각(`device.revoked`·`error{device_revoked}` 의 선택 칸 `at`, #577 관문 🟡-10). 형식이 틀리면 없음.
fn removed_at(frame: &Value) -> Option<String> {
    let at = frame.get("at").and_then(Value::as_str)?;
    lodelai_effects::UnixMillis::parse_rfc3339(at)
        .ok()
        .and_then(|t| t.to_rfc3339().ok())
}

/// 서버 응답을 기다리는 `send`.
struct Inflight {
    seq: i64,
    msg_id: String,
    to_user: String,
    /// 그 frame 을 쓴 때(#537 상한 [`crate::Config::send_ack_wait`] 의 시작).
    sent: Instant,
}

/// 코어가 낸 ack 하나의 `delivered_ack` 프레임 — 평소 ack 갈래와 닫기 갈래가 같이 쓴다. 못 연 글의 ack(= 못 엶 보고)는
/// 줄에서 차례를 기다려 sweep 이 내므로 `None`. 못 엶을 모르는 relay 면 줄에서 빼고 평소 ack 로 바로.
fn ack_frame(s: &Shared, unreadable_ack: bool, id: &str) -> Option<String> {
    if let Ok(mut q) = s.unreadable_queue.lock() {
        if unreadable_ack {
            if q.acked(id) {
                return None;
            }
        } else {
            q.forget(id);
        }
    }
    // 0.2.6 #809: 못 연 글(Unreadable)이면 그것을 아는 relay 에만 unreadable 을 싣는다.
    let unreadable = s.unreadable_acks.lock().is_ok_and(|mut u| u.remove(id));
    let mut f = json!({"t": "delivered_ack", "msg_id": id});
    if unreadable && unreadable_ack {
        f["unreadable"] = json!(true);
    }
    Some(f.to_string())
}

/// #1546 relay 의 `backlog_done` 뒤 이만큼 조용해야 코어에 「밀린 것 다 받음」을 알린다 — sweep(250ms) 한 번이 그 사이에
/// 돌아, 받은 Welcome 때문에 생기는 일(그 그룹 Update·끊긴 잎 빼기 행)이 큐에 들어갈 틈을 준다.
const BACKLOG_QUIET: Duration = Duration::from_millis(300);

/// 디렉터리 새로고침을 기다리는 `deliver`.
struct Waiting {
    message: Value,
    /// 그룹 변경의 relay 순서(묶음 16).
    group_seq: Option<u64>,
    since: Instant,
    /// g025g A7-b: 이 접속의 첫 디렉터리 전에 온 `deliver` 프레임 통째(서명 검사 전). 디렉터리가 오거나 [`DIR_FIRST_WAIT`] 가
    /// 지나면 `deliver` 갈래를 처음부터 다시 탄다(만료여도 거부하지 않음).
    before_dir: Option<Value>,
}

/// g025g A7-b: 접속 때 쌓인 `deliver` 가 디렉터리 답보다 먼저 온다(그룹이 없는 사람은 relay 가 directory 를 앞에 넣지 않음).
/// 낡은(또는 빈) 디렉터리로 Welcome 을 보면 `device_unknown` 으로 미뤄지고 뒤따른 글은 Unreadable 로 사라진다 — 이 접속의 첫
/// `directory`·`directory.update`(둘 다 접속 뒤 relay 가 새로 만든 전체 디렉터리) 까지 모든 deliver 를 순서대로 잡아 둔다.
/// 답은 이미 요청했으니 반드시 온다 — 쌓인 것이 많아도 넉넉하게.
const DIR_FIRST_WAIT: Duration = Duration::from_secs(30);

async fn connect_once(s: &mut Shared) -> End {
    let mut sd = s.shutdown.clone();
    let target = match crate::tls::target(&s.config.ws_url) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "서버 주소를 쓸 수 없다");
            return End::BeforeReady;
        }
    };
    let connector = target
        .tls
        .then(|| tokio_tungstenite::Connector::Rustls(crate::tls::client_config()));
    let connect = tokio_tungstenite::connect_async_tls_with_config(
        s.config.ws_url.as_str(),
        None,
        false,
        connector,
    );
    // §12-28 ②: 101 의 판 범위 헤더 — 없으면 8 전 relay 이거나 터널이 지운 것.
    // #1586: 헤더도 없고 /v1/info 도 못 읽었나 — Ready 앞에 코어로 알린다.
    let info_missing: bool;
    let (mut ws, upgrade_protocol, name_ok, os_feature, kp_reset, unreadable_ack, flags) = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(10), connect) => match r {
            Ok(Ok((ws, resp))) => {
                // §12-30: 켠 기능 — 운영자가 끄고 켤 수 있어 연결마다. #1586: 헤더가 지워졌으면 /v1/info 본문.
                let meta = relay_meta(&resp, &target).await;
                info_missing = meta.missing;
                let features = meta.features.as_deref();
                if let Ok(mut g) = s.groups.lock() {
                    *g = crate::blobio::groups_of(features);
                }
                let name_ok = crate::blobio::device_name_of(features);
                let os_feature = crate::blobio::device_os_of(features);
                let kp_reset = crate::blobio::kp_reset_of(features);
                let unreadable_ack = crate::blobio::unreadable_ack_of(features);
                s.abort_undeliverable_ok.store(
                    crate::blobio::feature_of(features, "abort_undeliverable"),
                    std::sync::atomic::Ordering::Relaxed,
                );
                s.agent_unavailable_ok.store(
                    crate::blobio::agent_unavailable_of(features),
                    std::sync::atomic::Ordering::Relaxed,
                );
                let no_duty = s.config.no_duty && crate::blobio::no_duty_of(features);
                let protocol = meta.protocol.clone();
                // #870·#872: 내 기기끼리 글 — 기능 표시 own_control 이나 그 판 이상인 relay 만. 켜면 hello.own 을 싣는다
                // (relay 는 hello.own 으로 붙은 기기에만 own_* 를 전한다. 옛 relay 는 hello 의 모르는 칸을 거절한다).
                let own = own_known(
                    crate::blobio::own_control_of(features),
                    protocol
                        .as_deref()
                        .and_then(crate::blobio::protocol_range)
                        .map(|(_, max)| max),
                );
                let look = own_known(
                    crate::blobio::look_of(features),
                    protocol
                        .as_deref()
                        .and_then(crate::blobio::protocol_range)
                        .map(|(_, max)| max),
                );
                let contacts = own_known(
                    crate::blobio::contacts_of(features),
                    protocol
                        .as_deref()
                        .and_then(crate::blobio::protocol_range)
                        .map(|(_, max)| max),
                );
                let org_move = crate::blobio::org_move_of(features);
                let org_leave = crate::blobio::org_leave_of(features);
                let member_remove_keeps = crate::blobio::feature_of(features, "member_remove_keeps");
                let org_create_code = crate::blobio::feature_of(features, "org_create_code");
                let org_color = crate::blobio::org_color_of(features);
                let lists = crate::blobio::feature_of(features, "lists");
                let late_proof = s.config.late_proof && crate::blobio::feature_of(features, "late_revoke_proof");
                s.late_proof.store(late_proof, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut sent) = s.late_proof_sent.lock() {
                    *sent = None;
                }
                let link_unblock = crate::blobio::feature_of(features, "link_unblock");
                let group_invite_cancel = crate::blobio::feature_of(features, "group_invite_cancel");
                let push_wake = crate::blobio::feature_of(features, "push_wake");
                let link_block = crate::blobio::feature_of(features, "link_block");
                let report = crate::blobio::feature_of(features, "report");
                let org_external = crate::blobio::feature_of(features, "org_external");
                let org_external_preview = crate::blobio::feature_of(features, "org_external_preview");
                let mutes = own_known(
                    crate::blobio::mutes_of(features),
                    protocol
                        .as_deref()
                        .and_then(crate::blobio::protocol_range)
                        .map(|(_, max)| max),
                );
                let push_prefs = crate::blobio::push_prefs_of(features);
                let push = crate::blobio::feature_of(features, "push");
                let alert_kinds = crate::blobio::own_alert_kinds_of(features);
                let alert_trouble = crate::blobio::feature_of(features, "own_alert_trouble");
                let alert_undelivered =
                    crate::blobio::feature_of(features, "own_alert_undelivered");
                let alert_waiting = crate::blobio::feature_of(features, "own_alert_waiting");
                let alert_mac_back = crate::blobio::feature_of(features, "own_alert_mac_back");
                let own_files = crate::blobio::feature_of(features, "own_control_files");
                let own_read_feature = crate::blobio::feature_of(features, "own_read");
                let live = crate::blobio::own_live_of(features);
                let live_items = crate::blobio::feature_of(features, "own_live_items");
                let live_waits = crate::blobio::feature_of(features, "own_live_waits");
                let live_dialog = crate::blobio::feature_of(features, "own_live_dialog");
                let pins = crate::blobio::pins_of(features);
                let away = crate::blobio::away_of(features);
                let next_turn = crate::blobio::next_turn_of(features);
                let history = crate::blobio::history_transfer_of(features);
                let push_token = crate::blobio::feature_of(features, "push_token");
                // 헤더가 없으면(터널) 이 주소에서 기억한 판 — healthz 또는 앞 hello 의 version_unsupported{max}([`End::StepDown`]).
                let relay_max = protocol
                    .as_deref()
                    .and_then(crate::blobio::protocol_range)
                    .map(|(_, max)| max)
                    .or_else(|| {
                        remembered_max(
                            &healthz_max()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                            &s.config.ws_url,
                            std::time::Instant::now(),
                        )
                    });
                (
                    ws,
                    protocol,
                    name_ok,
                    os_feature,
                    kp_reset,
                    unreadable_ack,
                    HelloFlags {
                        no_duty,
                        own,
                        look,
                        contacts,
                        org_move,
                        org_leave,
                        member_remove_keeps,
                        org_create_code,
                        org_color,
                        lists,
                        late_proof,
                        backlog_done: crate::blobio::feature_of(features, "backlog_done"),
                        link_unblock,
                        group_invite_cancel,
                        push_wake,
                        link_block,
                        report,
                        org_external,
                        org_external_preview,
                        mutes,
                        push_prefs,
                        push,
                        alert_kinds,
                        alert_trouble,
                        own_trouble: s.config.own_trouble_push && own && alert_trouble,
                        alert_undelivered,
                        own_undelivered: s.config.own_undelivered_push
                            && own
                            && alert_undelivered,
                        alert_waiting,
                        own_waiting: s.config.own_waiting_push && own && alert_waiting,
                        alert_mac_back,
                        own_mac_back: s.config.own_mac_back_push && own && alert_mac_back,
                        own_files,
                        own_read: s.config.own_read && own && own_read_feature,
                        live,
                        live_items,
                        live_waits,
                        live_dialog,
                        pins,
                        away,
                        next_turn,
                        push_token,
                        history,
                        relay_max,
                    },
                )
            }
            _ => return End::BeforeReady,
        },
        _ = sd.changed() => return End::Shutdown,
    };
    let ready = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(10), handshake(&s.config, &mut ws, flags)) => match r {
            Ok(Some(Handshake::Ready(r))) => r,
            Ok(Some(Handshake::Revoked(by, at))) => {
                // 다른 내 기기가 이 기기를 끊었다 — 다시 접속하지 않고 알린다(앱이 #325 로컬 지움을 한다).
                tracing::info!("이 기기는 계정에서 끊겼다 — 다시 접속하지 않는다");
                let _ = s.inbound.send(crate::Inbound::RemovedFromAccount { by, at }).await;
                return End::Revoked;
            }
            Ok(Some(Handshake::Suspended(until))) => {
                tracing::warn!(?until, "계정이 멈췄다(account_suspended) — 보통 다시 붙기를 멈춘다");
                let _ = s.inbound.send(crate::Inbound::AccountSuspended { until: until.clone() }).await;
                return End::Suspended(until);
            }
            Ok(Some(Handshake::Version(crate::VersionMismatch::ServerOutdated, Some(max))))
                if step_down_to(s.config.protocol, flags.relay_max, max) =>
            {
                tracing::warn!(max, "relay 가 내 판을 거절 — 그 relay 의 가장 높은 판으로 곧바로 다시 붙는다");
                healthz_max()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(s.config.ws_url.clone(), (std::time::Instant::now(), max));
                return End::StepDown;
            }
            Ok(Some(Handshake::Version(m, max))) => {
                tracing::warn!(?m, ?max, "relay 와 판이 맞지 않는다(version_unsupported)");
                let _ = s.inbound.send(crate::Inbound::VersionUnsupported(m, max)).await;
                return End::Version(m);
            }
            Ok(Some(Handshake::HelloRejected | Handshake::AuthRejected))
                if upgrade_protocol.is_none() && relay_outdated(&s.config.ws_url, &target).await =>
            {
                // 8 전 relay 는 판이 다른 hello 를 challenge 전에 끊는다(#552) — 26 §6 의 relay 옛 판과 같이(15분마다 한 번).
                tracing::warn!("판 범위 헤더 없는 relay 의 거절 — 8 전 relay 로 본다");
                let m = crate::VersionMismatch::ServerOutdated;
                // 8 전 relay — 받는 가장 높은 판은 7(29 §3).
                let _ = s.inbound.send(crate::Inbound::VersionUnsupported(m, Some(7))).await;
                return End::Version(m);
            }
            Ok(Some(Handshake::HelloRejected)) => return End::HelloRejected,
            Ok(Some(Handshake::AuthRejected)) => return End::AuthRejected,
            _ => return End::BeforeReady,
        },
        _ = sd.changed() => return End::Shutdown,
    };
    healthz_seen()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&s.config.ws_url);
    let mut ws = Ws::split(ws, s.config.ping_interval);
    let server = ready
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let pending = ready.get("pending").and_then(Value::as_u64).unwrap_or(0);
    let admin = ready.get("admin").and_then(Value::as_bool).unwrap_or(false);
    let push_token = ready.get("push_token").and_then(Value::as_bool);
    let groups = s.groups.lock().ok().and_then(|g| *g);
    // 29 §3: 이 relay 가 받는 가장 높은 판 — 101 헤더, 터널이 지웠으면 healthz(주소마다 기억, 못 읽어도 Ready 는 그대로).
    let protocol_max = match upgrade_protocol.as_deref() {
        Some(v) => crate::blobio::protocol_range(v).map(|(_, max)| max),
        None => tunneled_relay_max(&s.config.ws_url, &target).await,
    };
    // 이 클라이언트가 요구하는 판보다 낮은 relay(휴대폰 — 판 15 의 os·online 이 없으면 기기·맥 꺼짐 표시가 틀린다).
    if relay_too_old(s.config.min_protocol, protocol_max) {
        tracing::warn!(
            ?protocol_max,
            min = ?s.config.min_protocol,
            "relay 판이 이 클라이언트가 요구하는 판보다 낮다"
        );
        let m = crate::VersionMismatch::ServerOutdated;
        let _ = s
            .inbound
            .send(crate::Inbound::VersionUnsupported(m, protocol_max))
            .await;
        ws.close(None).await;
        return End::Version(m);
    }
    // os 칸을 아는 relay — 기능 헤더(터널이 지울 수 있음) 또는 판 15 이상.
    let os_ok = os_known(os_feature, protocol_max);
    // #874: 프로필 바꾸기는 붙어 있을 때만 하는 즉시 동작이다 — 끊기기 전 못 나간 look 프레임은 붙을 때 버린다(늦게 저절로
    // 바뀌지 않게, 관문 ❌). look 을 모르는 relay 면 그 칸을 거절하기도 한다(설계 §7). 코어는 Ready 에서 가림을 푼다.
    let look_dropped = match s.store.drop_look_frames() {
        Ok(n @ 1..) => {
            tracing::info!(n, "붙을 때 큐에 남은 look 프레임을 버림");
            u32::try_from(n).unwrap_or(u32::MAX)
        }
        _ => 0,
    };
    if let Ok(mut t) = s.self_start_tried.lock() {
        *t = None;
    }
    // 흘림도 낡았다 — 다만 끊긴 사이 생긴 '승인 기다림'은 한 번 보낸다(코어는 이미 그 카드를 본 것으로 적었다).
    // #1861: Ready 를 알리기 전에 비운다 — 코어가 Ready 를 받고 다시 청한 것(own_sync·대화/화면 보기)이 이 비우기에
    // 같이 쓸려 나가지 않게(앱을 막 띄워 연 대화가 「다시」로 떨어지던 것).
    let mut drained = Vec::new();
    while let Ok(o) = s.own_stream.try_recv() {
        drained.push(o);
    }
    // #1042 ④: 흘림 줄도 낡았다 — own_stream 은 지금 붙어 있는 기기에만.
    own_pace(s).clear();
    if s.inbound
        .send(crate::Inbound::RelayInfoMissing(info_missing))
        .await
        .is_err()
    {
        return End::Shutdown;
    }
    // #2450 ⑤ 맥이 caps notify_back 을 실을지(Ready 를 받은 코어가 다음 own_state 를 만들기 전에 적는다).
    s.mac_back_known.store(
        flags.own && flags.alert_mac_back,
        std::sync::atomic::Ordering::SeqCst,
    );
    // #2439 맥이 caps type_files 를 실을지 — 같은 때.
    s.own_files_known.store(
        flags.own && flags.own_files,
        std::sync::atomic::Ordering::SeqCst,
    );
    // #2593 코어가 own_read 를 보낼지 — 이 연결이 hello.own_read 를 실었을 때만(relay 가 own_read 를 모르면 읽음은 기기 로컬).
    s.own_read_known
        .store(flags.own_read, std::sync::atomic::Ordering::SeqCst);
    if s.inbound
        .send(crate::Inbound::Ready {
            server,
            pending,
            admin,
            groups,
            protocol_max,
            own: flags.own,
            look: flags.look,
            look_dropped,
            contacts: flags.contacts,
            org_move: flags.org_move,
            org_leave: flags.org_leave,
            member_remove_keeps: flags.member_remove_keeps,
            org_create_code: flags.org_create_code,
            org_color: flags.org_color,
            lists: flags.lists,
            link_unblock: flags.link_unblock,
            group_invite_cancel: flags.group_invite_cancel,
            push_wake: flags.push_wake,
            link_block: flags.link_block,
            report: flags.report,
            org_external: flags.org_external,
            org_external_preview: flags.org_external_preview,
            mutes: flags.mutes,
            pins: flags.pins,
            push_prefs: flags.push_prefs,
            next_turn: flags.next_turn,
            push: flags.push,
            push_token,
        })
        .await
        .is_err()
    {
        return End::Shutdown;
    }
    // 묶음 22 §7: 큐 맨 앞 send 행의 MLS 그룹 준비(KeyPackage 가져오기 → 시작 → Add Commit).
    let mut boot: Option<Boot> = None;
    // hosted 11-04 C: 물러서 있어(`Boot::Backoff`) 차례를 넘긴 행의 boot — 그 행이 다시 차례가 되면 돌려 놓는다.
    let mut parked: std::collections::HashMap<i64, Boot> = std::collections::HashMap::new();
    // 묶음 22 §3: 첫 KeyPackage 묶음은 디렉터리 요청 앞에. 바로 뒤에 ping 을 보내 그 pong 으로 relay 가 묶음을 처리했음을 안다 —
    // relay 는 접속 때 directory 를 먼저 밀어 주기도 해서(그룹이 있는 사용자) directory 는 이 묶음의 답이 아니다. 그것으로 표시하면
    // 승인 닫기가 묶음을 처리하기 전에 끊었을 때 '올렸음'으로 남아 KP 가 relay 에 영영 없다(#846 mls_e2e 간헐, 백엔드 진단).
    let mut kp_unconfirmed = false;
    // 지난 연결에서 보내고 pong 을 못 받은 답 없는 행은 큐에 남아 있다 — 이 연결에서 다시 보낸다.
    if let Ok(mut u) = s.unacked_rows.lock() {
        u.clear();
    }
    let kp_now = s.clock.now().0;
    if let Some(f) = s.mls.as_deref().and_then(|m| {
        crate::mls_conn::first_publish(m, s.config.key_package_target, kp_reset, kp_now)
    }) {
        if !send_text(&mut ws, f).await {
            return End::AfterReady;
        }
        if ws.ping_counted().await.is_none() {
            return End::AfterReady;
        }
        kp_unconfirmed = true;
    } else if let Some(f) = s
        .mls
        .as_deref()
        .and_then(|m| crate::mls_conn::rotate_last_resort(m, kp_now))
    {
        // #896: 마지막 수단이 60일 넘었다 — 만료 전에 갈아 둔다. 못 닿아도 relay 가 만료 뒤 `low{last_resort:false}` 로 받는다.
        if !send_text(&mut ws, f).await {
            return End::AfterReady;
        }
    }
    // #1517: 「이번 접속에서 받은 디렉터리」 셈과 그 확인을 기다리던 행은 접속마다 새로.
    if let Ok(mut g) = s.duty_guard.lock() {
        g.connected();
    }
    if !send_text(&mut ws, json!({"t": "directory.list"}).to_string()).await {
        return End::AfterReady;
    }
    // 묶음 22 §9: 막힌 대화는 접속마다 다시 알린다(코어는 저장하지 않는다).
    if let Some(m) = s.mls.as_deref() {
        for (conversation, state, lost_since) in crate::mls_conn::blocked_conversations(m) {
            if s.inbound
                .send(crate::Inbound::ConversationSync {
                    conversation,
                    state: Some(state),
                    lost_since,
                })
                .await
                .is_err()
            {
                return End::Shutdown;
            }
        }
    }

    let (ack_tx, mut ack_rx) = mpsc::unbounded_channel::<String>();
    // 첨부 작업(묶음 15): 작업이 보낼 프레임·relay 응답 대기표·작업 손잡이(연결이 끝나면 멈춘다).
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<String>();
    let waiters = Arc::new(crate::files::Waiters::default());
    let mut tasks = crate::files::Tasks::default();
    let files_ctx = crate::files::Ctx {
        store: s.store.clone(),
        keys: s.config.keys.clone(),
        rng: s.rng.clone(),
        target: target.clone(),
        dir: s.config.blobs_dir(),
        frames: frame_tx,
        waiters: waiters.clone(),
        inbound: s.inbound.clone(),
        avatar_retry: (s.config.avatar_retry_first, s.config.avatar_retry_max),
        avatar_slow_notice: s.config.avatar_slow_notice,
        avatar_fails: Arc::default(),
        avatar_waiting_shown: Arc::default(),
    };
    // §5c: 큰 group Handshake 를 blob 으로 올리는 작업(맨 앞 `mls_blob` 행)·blob 칸 받기 작업·올리기 실패 횟수.
    let mut mls_up: Option<(i64, tokio::task::JoinHandle<bool>)> = None;
    // 앞 접속에서 받아 둔 GroupInfo 답은 낡았을 수 있다 — 새로 묻는다(#2225).
    if let Ok(mut a) = s.rejoin_answers.lock() {
        a.clear();
    }
    // #2230 임자 없는 pending 의 물음도 이번 연결에서 처음부터(다시 붙은 뒤 처음 묻기).
    if let Ok(mut a) = s.pending_asks.lock() {
        a.clear();
    }
    let mut blob_get: Option<(BlobJob, tokio::task::JoinHandle<Option<Value>>)> = None;
    let mut blob_fails: std::collections::HashMap<i64, u32> = std::collections::HashMap::new();
    // 응답을 기다리는 send: (seq, msg_id)
    let mut inflight: Option<Inflight> = None;
    let mut waiting: VecDeque<Waiting> = VecDeque::new();
    let mut directory_requested = true;
    // g025g A7-b: 이 접속에서 디렉터리를 받았나 — 받기 전 deliver 는 waiting 에 잡아 둔다([`DIR_FIRST_WAIT`]).
    let mut dir_seen = false;
    // #1546 relay 의 backlog_done 을 받았다 — 아직 코어에 알리지 않았다. relay 의 신호는 「큐에 다 넣었다」일 뿐이라, 받은
    // 것을 다 넘기고 그 때문에 이 기기가 스스로 보낸 것(Welcome 뒤 다시 들기·KeyPackage 채우기 등)의 답까지 받아 조용해진
    // 뒤에 알린다([`BACKLOG_QUIET`]). `quiet_since` = 조용해진 때(무엇이든 받거나 할 일이 생기면 다시 잰다).
    let mut backlog_held = false;
    let mut quiet_since: Option<Instant> = None;
    // 조용해진 뒤 sweep 이 한 번 돌았나 — 받은 Welcome 때문에 생기는 행은 sweep 이 만든다. 고리가 멈췄다 돌아와 pace 가
    // 먼저 뽑혀도 그 행이 큐에 들기 전에는 알리지 않는다.
    let mut quiet_swept = false;
    // 기기 폐기 요청(#1087): 앞 접속에서 보낸 뒤 끊긴 것은 결과를 모른다 — 버려 요청자는 `Unreachable`. 아직 안 보낸 것은 이
    // 접속에서 이어 간다(막힘 시계는 새로 — 끊긴 동안은 큐가 줄 수 없었다).
    if s.revoke_req
        .as_ref()
        .is_some_and(|r| r.sent || r.tx.is_closed())
    {
        s.revoke_req = None;
    }
    if let Some(r) = s.revoke_req.as_mut() {
        r.moved = Instant::now();
    }
    // 보낸 대상 지정 폐기(대상 device_id, 응답 받을 곳). 연결이 끊기면 버려져 요청자는 `Unreachable`.
    // 보낸 시각도 둔다 — 요청자가 포기했거나(시간 초과) 서버가 답하지 않으면 큐를 계속 멈추지 않게 비운다.
    let mut other: Option<(Control, oneshot::Sender<ControlAnswer>, Instant)> = None;
    // #845 §7-13: 답을 기다리다 포기한 link.request 의 req(1분) — 늦게 온 link.sent·error{ref} 를 버린다(rate_limited 가 연결을
    // 끊는 길로 가지 않게).
    let mut gave_up_links: VecDeque<(String, Instant)> = VecDeque::new();
    let my_device = s.config.keys.device_id().as_str().to_owned();
    // #490 ⑦(28 §4): 기기 이름. 첫 디렉터리에서 한 번 견주고(`name_checked`), 보낼 것(`name_due`)은 관리 요청이 없을 때
    // 보낸다. 보낸 뒤(`name_sent`)엔 그 답을 받거나 NAME_WAIT 이 지날 때까지 관리 요청을 꺼내지 않는다(계약 8cd7072c).
    let mut name_checked = false;
    let mut name_due: Option<(String, Option<String>)> = None;
    let mut name_sent: Option<((String, Option<String>), Instant)> = None;
    // 기기 등록 요청 하나와, `device.register` 를 이미 보냈는지.
    let mut register: Option<RegisterRequest> = None;
    let mut register_sent = false;
    let mut pace = tokio::time::interval(s.config.send_interval);
    pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval(s.config.ping_interval);
    ping.tick().await; // 첫 틱은 즉시 — 버린다
    let mut sweep = tokio::time::interval(Duration::from_millis(250));
    // #1033 리뷰 권고: 루프가 오래 못 돌았다 돌아온 첫 sweep 은 답 기한을 보지 않는다 — 이미 와 있는 pong 을 읽기 전에 끊지 않게.
    let mut last_sweep = Instant::now();
    let mut last_rx = tokio::time::Instant::now();
    // 이 연결에서 시도한 첨부 받기: (시도 수, 다음에 다시 받아도 되는 때). 일시 실패는 행이 남으므로 그때 다시 받는다
    // (30초·2분·10분 물러섬, 계약 617858e4) — 받은 요청은 첨부가 다 끝나야 세션에 들어가므로 다음 연결까지 미루지 않는다.
    let mut tried: std::collections::HashMap<(String, u32), (u32, Instant)> =
        std::collections::HashMap::new();

    // 끊긴 사이 쌓인 입력 중 표시는 이미 낡았다(#613 — 받는 쪽은 6초면 끈다) — 버린다.
    while s.typing.try_recv().is_ok() {}
    if flags.own
        && late_alert(drained, Instant::now())
        && !send_text(&mut ws, json!({"t": "own_alert"}).to_string()).await
    {
        return End::AfterReady;
    }
    // #1249: 끊긴 사이 생긴 「에이전트 문제」는 버리지 않는다 — 그 사이 풀렸으면 코어가 이미 내렸다.
    if let Some(f) = trouble_frame(&s.trouble, flags.own, flags.alert_trouble) {
        if !send_text(&mut ws, f).await {
            return End::AfterReady;
        }
    }
    // #2137: 끊긴 사이 생긴 「내 글이 안 들어감」도 버리지 않는다.
    if let Some(f) = undelivered_frame(&s.undelivered, flags.own, flags.alert_undelivered) {
        if !send_text(&mut ws, f).await {
            return End::AfterReady;
        }
    }
    // #2338: 끊긴 사이 생긴 「맥 작업 화면에서 기다림」도(그새 풀렸으면 이미 내려져 안 감).
    if let Some(f) = waiting_frame(&s.waiting, flags.own, flags.alert_waiting) {
        if !send_text(&mut ws, f).await {
            return End::AfterReady;
        }
    }
    // #2450 ⑤: 끊긴 사이 생긴 「맥 켜짐」 알림도(맥이 붙자마자 부르므로 대개 여기서 나간다).
    for (held, kind) in [
        (&s.mac_back_sent, "mac_back_sent"),
        (&s.mac_back_launch, "mac_back_launch"),
    ] {
        if let Some(f) = mac_back_frame(held, flags.own, flags.alert_mac_back, kind) {
            if !send_text(&mut ws, f).await {
                return End::AfterReady;
            }
        }
    }
    let mut asleep = s.away.asleep.subscribe();
    loop {
        ws.beat();
        // #1042: 흘림 줄이 예산을 기다리면 그 창이 빠질 때 깬다(팔 안에서 자지 않는다 — ping·답 기한이 밀리지 않게).
        let pace_at = own_pace(s).next_at();
        tokio::select! {
            _ = sd.changed() => {
                // #1546 코어가 이미 낸 ack 는 닫기 전에 내보낸다 — 안 그러면 다음 접속(다음 깨우기) 때 같은 글이 다시 온다.
                // 못 엶 보고로 줄 선 것은 두었다가 다음 접속에 낸다(다시 받는다).
                while let Ok(id) = ack_rx.try_recv() {
                    let Some(f) = ack_frame(s, unreadable_ack, &id) else {
                        continue;
                    };
                    if !send_text(&mut ws, f).await {
                        break;
                    }
                }
                // #870: 앱 종료면 quit, 휴대폰이 뒤로 감이면 sleep 을 싣고 나갈 때까지 기다린다. 그 밖의 멈춤(계정 바꿈)은 이유 없음.
                if s.away.quit.load(std::sync::atomic::Ordering::Relaxed) {
                    ws.close_flushed(Some("quit")).await;
                } else if s.away.background.load(std::sync::atomic::Ordering::Relaxed) {
                    ws.close_flushed(Some("sleep")).await;
                } else {
                    ws.close(None).await;
                }
                return End::Shutdown;
            }
            _ = async { asleep.wait_for(|a| *a).await.is_ok() } => {
                tracing::info!("맥이 잠든다 — sleep 으로 닫고 깰 때까지 다시 붙지 않는다");
                ws.close_flushed(Some("sleep")).await;
                return End::Asleep;
            }
            frame = recv_json_or_end(&mut ws) => {
                let _arm = ArmTimer::start("recv");
                let Some(frame) = frame else {
                    // relay 가 닫았거나 망이 끊겼다 — 끊긴 때를 relay 로그와 맞춰 보려고 남긴다(hosted 11-04).
                    tracing::info!("relay 연결이 끝남 — 다시 접속");
                    return End::AfterReady;
                };
                last_rx = tokio::time::Instant::now();
                ws.got_frame();
                quiet_since = None;
                quiet_swept = false;
                // 첨부 요청의 답(ref 있는 error 포함) — 연결을 끊는 rate_limited 처리보다 먼저.
                if waiters.answer(&frame) {
                    continue;
                }
                let t = frame.get("t").and_then(Value::as_str);
                // 첫 묶음이 처리됐다(묶음 바로 뒤 ping 의 pong — relay 는 받은 순서대로 처리한다) — 또는 relay 가 이미 상한만큼
                // 가졌다(표시 전에 꺼져 다시 올린 경우). 어느 쪽이든 다음 접속부터 다시 올리지 않는다.
                let kp_full = t == Some("error")
                    && frame.get("code").and_then(Value::as_str) == Some("protocol")
                    && frame.get("message").and_then(Value::as_str) == Some("key_packages.publish 상한");
                if t == Some("pong") {
                    ws.pongs += 1;
                    settle_unacked(s, ws.pongs);
                }
                if kp_unconfirmed && (t == Some("pong") || kp_full) {
                    kp_unconfirmed = false;
                    if let Some(m) = s.mls.as_deref() {
                        crate::mls_conn::mark_published(m, s.clock.now().0);
                    }
                }
                if kp_full {
                    continue;
                }
                if let Some(m) = s.mls.as_deref() {
                    if t == Some("group_info")
                        && s.drop_group_info.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        continue;
                    }
                    match boot_frame(s, &mut ws, m, &mut boot, t, &frame).await {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return e,
                    }
                    // #2225 맡겨 둔 다시 들기 행의 GroupInfo 답 — 그 행이 다시 차례가 되면 쓰게 받아 둔다. 임자 없는 답은 버린다.
                    if t == Some("group_info") {
                        let g = frame.get("group").and_then(Value::as_str);
                        let hit = parked
                            .iter()
                            .find(|(q, b)| {
                                matches!(b, Boot::Rejoin { .. })
                                    && g.is_some()
                                    && rejoin_ask_gid(s, **q).as_deref() == g
                            })
                            .map(|(q, _)| *q);
                        if let Some(q) = hit {
                            parked.remove(&q);
                            if let Ok(mut a) = s.rejoin_answers.lock() {
                                a.insert(q, frame.clone());
                            }
                            s.wake.notify_one();
                        } else if let Some(g) = g {
                            // #2230 임자 없는 내 pending 때문에 물은 것이면 그 epoch 로 가른다.
                            let relay = frame.get("epoch").and_then(Value::as_u64);
                            if let Err(e) = pending_answer(s, m, g, relay).await {
                                return e;
                            }
                        }
                        continue;
                    }
                }
                // 입력 중 표시(#613) — 저장하지 않고 그대로 코어에.
                if t == Some("typing") {
                    match serde_json::from_value::<lodelai_protocol::generated::ws::TypingNotice>(frame.clone()) {
                        Ok(n) => {
                            let i = Inbound::Typing {
                                from: n.from.to_string(),
                                group: n.group.map(|g| g.to_string()),
                                on: n.on,
                            };
                            if s.inbound.send(i).await.is_err() {
                                return End::Shutdown;
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "typing 꼴 틀림 — 버림"),
                    }
                    continue;
                }
                // 실시간 현황을 받는 휴대폰이 있나(#882) — 꼴이 틀리면 버린다(값은 로그에 남기지 않는다).
                if t == Some("own_live.want") {
                    if let Some(on) = frame.get("on").and_then(serde_json::Value::as_bool) {
                        // #1104 줄을 그리는 휴대폰이 있나 — relay 가 own_live_items 를 알 때만 믿는다.
                        let items = flags.live_items
                            && frame.get("items").and_then(serde_json::Value::as_bool) == Some(true);
                        if s.inbound.send(Inbound::OwnLiveWant { on, items }).await.is_err() {
                            return End::Shutdown;
                        }
                    }
                    continue;
                }
                // 내 기기 흘림(#870) — 저장·ack 없이 풀어서 코어에. 못 풀거나 재생이면 조용히 버린다.
                if t == Some("own_stream") {
                    match serde_json::from_value::<lodelai_protocol::generated::ws::OwnStreamNotice>(frame.clone()) {
                        Ok(n) => {
                            if let Some(i) = own_stream_in(s, &my_device, &n) {
                                if s.inbound.send(i).await.is_err() {
                                    return End::Shutdown;
                                }
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "own_stream 꼴 틀림 — 버림"),
                    }
                    continue;
                }
                if t == Some("group_alert") {
                    match serde_json::from_value::<lodelai_protocol::generated::ws::GroupAlert>(
                        frame.clone(),
                    ) {
                        Ok(a) => {
                            if s.inbound.send(Inbound::GroupAlert(a)).await.is_err() {
                                return End::Shutdown;
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "group_alert 꼴 틀림 — 버림"),
                    }
                    continue;
                }
                if matches!(t, Some("commit_final" | "commit_void")) {
                    if let Some(m) = s.mls.as_deref() {
                        if let Err(e) = group_result(s, m, &frame).await {
                            return e;
                        }
                        // 다시 들기(external commit) 확정으로 이 기기에 그룹이 생겼을 수 있다(#846 ①).
                        if let Err(e) = joining_update(s, m, false).await {
                            return e;
                        }
                    }
                    continue;
                }
                if t == Some("backlog_done") {
                    // #1546 접속 때 밀려 있던 것을 relay 가 다 보냈다 — 조용해지면 알린다(pace 갈래).
                    backlog_held = true;
                    quiet_since = None;
                    quiet_swept = false;
                    continue;
                }
                if t == Some("rejoin_needed") {
                    if let Some(m) = s.mls.as_deref() {
                        for g in frame.get("groups").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                            note_rejoin_lost(s, m, g);
                            rejoin_signaled(s, m, g);
                            enqueue_rejoin(s, m, g);
                        }
                    }
                    continue;
                }
                if t == Some("duty") {
                    if let Some(m) = s.mls.as_deref() {
                        take_duty(s, m, &frame);
                    }
                    continue;
                }
                if t == Some("key_packages.low") {
                    if let Some(f) = s.mls.as_deref().and_then(|m| crate::mls_conn::refill(m, &frame, s.config.key_package_target, s.clock.now().0)) {
                        if !send_text(&mut ws, f).await {
                            return End::AfterReady;
                        }
                    }
                    continue;
                }
                let target = frame.get("device_id").and_then(Value::as_str).filter(|d| *d != my_device);
                // #1479 뒤늦은 폐기 증명의 답: 붙음(`by: recovery`, 관리자가 앞당겨 끊은 것이면 `by: admin_device`)이면 끝, 그 밖이면 메일 확인 끊기가 아닌 폐기라 그만둔다.
                // 거절(`error{protocol, device.revoke}`)은 까닭을 가를 수 없어 이 접속에서는 멈추고 다음 접속에 다시(횟수 상한).
                let late = s.late_proof_sent.lock().ok().and_then(|g| g.clone()).filter(|d| !d.is_empty());
                let user_revoke = other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::RevokeDevice { .. }));
                if let Some(sent) = late.filter(|_| !user_revoke) {
                    let refused = t == Some("error")
                        && frame.get("code").and_then(Value::as_str) == Some("protocol")
                        && frame.get("message").and_then(Value::as_str) == Some("device.revoke");
                    if t == Some("device.revoked") && target == Some(sent.as_str()) {
                        let state = if matches!(frame.get("by").and_then(Value::as_str), Some("recovery" | "admin_device")) { "proved" } else { "refused" };
                        tracing::info!(device_id = sent, state, "뒤늦은 폐기 증명의 답");
                        if let Err(e) = s.store.set_recover_state(&sent, state) {
                            tracing::warn!(error = %e, "끊기 대상 상태 저장 실패");
                        }
                        if let Ok(mut g) = s.late_proof_sent.lock() {
                            *g = None;
                        }
                        continue;
                    }
                    // 이 기기가 아직 승인 전이라 막힌 것(ref 없는 `device_unconfirmed`, 걸린 제어 요청 없음) — 증명 탓이 아니니
                    // 횟수를 되돌리고, 승인되어 다시 붙는 다음 접속에 보낸다.
                    let unconfirmed = t == Some("error")
                        && frame.get("code").and_then(Value::as_str) == Some("device_unconfirmed")
                        && frame.get("ref").is_none()
                        && other.is_none();
                    if unconfirmed {
                        tracing::info!(device_id = sent, "뒤늦은 폐기 증명 — 이 기기가 아직 승인 전, 횟수 되돌림");
                        if let Err(e) = s.store.unbump_recover_tries(&sent) {
                            tracing::warn!(error = %e, "끊기 대상 횟수 되돌리기 실패");
                        }
                        if let Ok(mut g) = s.late_proof_sent.lock() {
                            *g = Some(String::new());
                        }
                        continue;
                    }
                    if refused {
                        tracing::warn!(device_id = sent, "뒤늦은 폐기 증명이 거절됨 — 이 접속에서는 그만");
                        if let Ok(mut g) = s.late_proof_sent.lock() {
                            *g = Some(String::new());
                        }
                        continue;
                    }
                }
                if t == Some("device.revoked") && target.is_some() {
                    // 다른 기기 끊기의 응답 — 이 연결은 그대로.
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::RevokeDevice { device_id: want, .. } if Some(want.as_str()) == target)) {
                        if let Some((_, r, _)) = other.take() {
                            let _ = r.send(ControlAnswer::Done);
                        }
                    }
                    continue;
                }
                // 메일 확인 끊기(#577 §4): 걸기·취소의 답, 이 기기가 대상이면 막기 카드 재료.
                if matches!(t, Some("device.recover_scheduled" | "device.recover_canceled")) {
                    let want = if t == Some("device.recover_scheduled") { Control::Recover } else { Control::RecoverCancel };
                    // #1479: 이 기기가 건 끊기의 답이 보여 준 대상을 적어 둔다(뒤늦은 폐기 증명은 여기 적힌 기기에만 서명).
                    // 걸지 않았는데 온 답은 적지 않는다. 취소·막힘이면 아직 끊기지 않은 것을 지운다.
                    if want == Control::Recover {
                        if other.as_ref().is_some_and(|(c, _, _)| *c == want) {
                            let targets: Vec<String> = frame.get("targets").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
                            if let Err(e) = s.store.confirm_recover_targets(&targets) {
                                tracing::warn!(error = %e, "끊기 대상 적기 실패");
                            }
                        }
                    } else if let Err(e) = s.store.drop_recover_scheduled() {
                        tracing::warn!(error = %e, "끊기 대상 지우기 실패");
                    }
                    if other.as_ref().is_some_and(|(c, _, _)| *c == want) {
                        if let Some((_, r, _)) = other.take() {
                            let _ = r.send(ControlAnswer::Done);
                        }
                    }
                    continue;
                }
                if t == Some("device.recover_against") {
                    let g = |k: &str| frame.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
                    let requester = frame
                        .pointer("/requester/device_id")
                        .or_else(|| frame.get("requester"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let _ = s.inbound.send(crate::Inbound::RecoverAgainst { at: g("at"), requester }).await;
                    continue;
                }
                if t == Some("device.recover_against_ended") {
                    if other.as_ref().is_some_and(|(c, _, _)| *c == Control::RecoverBlock) {
                        if let Some((_, r, _)) = other.take() {
                            let _ = r.send(ControlAnswer::Done);
                        }
                    }
                    let reason = frame.get("reason").and_then(Value::as_str).unwrap_or_default().to_owned();
                    let _ = s.inbound.send(crate::Inbound::RecoverAgainstEnded { reason }).await;
                    continue;
                }
                if t == Some("error")
                    && frame.get("code").and_then(Value::as_str) == Some("recover_refused")
                {
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::Recover | Control::RecoverCancel | Control::RecoverBlock)) {
                        if let Some((_, r, _)) = other.take() {
                            let g = |k: &str| frame.get(k).and_then(Value::as_str).map(str::to_owned);
                            let _ = r.send(ControlAnswer::RecoverRefused { reason: g("reason").unwrap_or_default(), until: g("until") });
                        }
                    }
                    continue;
                }
                if t == Some("server.status") {
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::ServerStatus)) {
                        if let Some((_, r, _)) = other.take() {
                            let _ = r.send(ControlAnswer::Status(Box::new(frame)));
                        }
                    }
                    continue;
                }
                if t == Some("invite.created") {
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::InviteCreate(_))) {
                        if let Some((_, r, _)) = other.take() {
                            let g = |k: &str| frame.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
                            let _ = r.send(ControlAnswer::Invite { token: g("token"), expires_at: g("expires_at") });
                        }
                    }
                    continue;
                }
                // #880 pin.set 은 성공 답이 없고 거절만 error{ref: "pin.N"} 로 온다 — 코어가 relay 목록으로 되돌린다.
                if t == Some("error")
                    && frame
                        .get("ref")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.starts_with("pin."))
                {
                    let code = frame.get("code").and_then(Value::as_str).unwrap_or_default().to_owned();
                    tracing::info!(code, "pin.set 거절");
                    let _ = s.inbound.send(crate::Inbound::PinRefused { code }).await;
                    continue;
                }
                // #845 연락 요청의 답은 req 로 맞춘다 — link.sent{req, unknown?}, 또는 error{ref: req}(한도·꼴).
                let link_req = match t {
                    Some("link.sent" | "contact_link" | "contact_link.preview" | "org.invite.sent" | "group.invite.sent" | "report.sent" | "org.code.check" | "org.join" | "org.create" | "org.external.preview") => frame.get("req"),
                    Some("error") => frame.get("ref"),
                    _ => None,
                }
                .and_then(Value::as_str);
                if let Some(lr) = link_req {
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::Link { req: Some(q), .. } if q == lr)) {
                        if let Some((_, r, _)) = other.take() {
                            let a = if matches!(t, Some("org.invite.sent" | "group.invite.sent" | "report.sent")) {
                                ControlAnswer::LinkSent { unknown: false }
                            } else if t == Some("link.sent") {
                                ControlAnswer::LinkSent { unknown: frame.get("unknown") == Some(&Value::Bool(true)) }
                            } else if matches!(t, Some("contact_link.preview" | "org.code.check" | "org.join" | "org.create" | "org.external.preview")) {
                                let mut v = frame.clone();
                                if let Some(o) = v.as_object_mut() {
                                    o.remove("t");
                                    o.remove("req");
                                }
                                if t == Some("contact_link.preview") {
                                    ControlAnswer::LinkPreview(v)
                                } else {
                                    ControlAnswer::LinkFrame(v)
                                }
                            } else if t == Some("contact_link") {
                                match frame.get("token").and_then(Value::as_str) {
                                    Some(token) => ControlAnswer::ContactLink { token: token.to_owned() },
                                    None => ControlAnswer::Refused,
                                }
                            } else {
                                match frame.get("code").and_then(Value::as_str) {
                                    Some("rate_limited") => ControlAnswer::LinkLimited {
                                        until: frame
                                            .get("until")
                                            .and_then(Value::as_str)
                                            .filter(|u| lodelai_effects::UnixMillis::parse_rfc3339(u).is_ok())
                                            .map(str::to_owned),
                                    },
                                    Some("internal") => ControlAnswer::Internal,
                                    // #923 승인 전 기기의 report·link.block 거절(ref 있음).
                                    Some("device_unconfirmed") => ControlAnswer::DeviceUnconfirmed,
                                    _ => ControlAnswer::Refused,
                                }
                            };
                            let _ = r.send(a);
                        }
                        continue;
                    }
                    // 포기한 요청에 늦게 온 답.
                    gave_up_links.retain(|(_, at)| at.elapsed() < Duration::from_secs(60));
                    if matches!(t, Some("link.sent" | "contact_link" | "contact_link.preview" | "org.invite.sent" | "group.invite.sent" | "report.sent" | "org.code.check" | "org.join" | "org.create" | "org.external.preview"))
                        || gave_up_links.iter().any(|(q, _)| q == lr)
                    {
                        continue;
                    }
                }
                // 모바일 검증: 푸시 등록의 답은 req 로 맞춘다 — push.ok{req}, 또는 error{ref: req}. relay 내부 오류는 결과를 모르니
                // 요청자에게 Unreachable(보낸 쪽을 버린다), 그 밖의 오류는 거절.
                let push_req = match t {
                    Some("push.ok" | "push.live.ok") => frame.get("req"),
                    Some("error") => frame.get("ref"),
                    _ => None,
                }
                .and_then(Value::as_str);
                if let Some(pr) = push_req {
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::PushRegister { req, .. } if req == pr)) {
                        if let Some((_, r, _)) = other.take() {
                            let g = |k: &str| frame.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
                            if t == Some("push.ok") {
                                let _ = r.send(ControlAnswer::Push { salt: g("salt"), key: g("key") });
                            } else if frame.get("code").and_then(Value::as_str) != Some("internal") {
                                let _ = r.send(ControlAnswer::Refused);
                            }
                        }
                        continue;
                    }
                    // #882 현황 받기의 답도 req 로 맞춘다.
                    if other.as_ref().is_some_and(|(c, _, _)| matches!(c, Control::PushLive { req, .. } if req == pr)) {
                        if let Some((_, r, _)) = other.take() {
                            if t == Some("push.live.ok") {
                                let _ = r.send(ControlAnswer::Done);
                            } else if frame.get("code").and_then(Value::as_str) != Some("internal") {
                                let _ = r.send(ControlAnswer::Refused);
                            }
                        }
                        continue;
                    }
                    // 포기한 등록에 늦게 온 답 — 할 일 없음.
                    if matches!(t, Some("push.ok" | "push.live.ok")) {
                        continue;
                    }
                }
                // #490 ⑦: 첫 디렉터리에서 내 이름과 견주고, 보낸 이름의 답(내 기기에 그 이름이 실린 디렉터리)을 받는다.
                if matches!(t, Some("directory" | "directory.update")) {
                    if !name_checked && t == Some("directory") {
                        name_checked = true;
                        name_due = wanted_name(s, name_ok, os_ok, &frame, &my_device);
                    }
                    if name_sent.as_ref().is_some_and(|(n, _)| name_landed(&frame, &my_device, n)) {
                        name_sent = None;
                    }
                }
                // 보낸 이름을 relay 가 받지 않았다(형식·시간당 상한) — 이 답은 여기서 끝낸다. 연결을 끊는 rate_limited 로 가지 않게.
                if name_sent.is_some()
                    && t == Some("error")
                    && frame.get("ref").is_none()
                    && matches!(frame.get("code").and_then(Value::as_str), Some("protocol" | "rate_limited"))
                {
                    tracing::info!(code = ?frame.get("code"), "기기 이름을 relay 가 받지 않았다");
                    name_sent = None;
                    continue;
                }
                // 관리자 동작(조직·팀)은 성공 응답이 따로 없다 — 큐를 멈춘 동안 온 다음 디렉터리가 그 결과다.
                if matches!(t, Some("directory" | "directory.update"))
                    && other.as_ref().is_some_and(|(c, _, _)| {
                        admin_control(c)
                    })
                {
                    if let Some((_, r, _)) = other.take() {
                        let _ = r.send(ControlAnswer::Done);
                    }
                }
                if t == Some("error") && frame.get("ref").is_none() {
                    let code = frame.get("code").and_then(Value::as_str);
                    // #877 조직 나가기가 됐다 — relay 가 org_changed 로 닫는다(아래 handle_frame 이 곧바로 다시 붙게 끝낸다).
                    if code == Some("org_changed")
                        && matches!(other, Some((Control::OrgLeave, _, _)))
                    {
                        if let Some((_, r, _)) = other.take() {
                            let _ = r.send(ControlAnswer::Done);
                        }
                    }
                    // 자기 폐기가 마지막 관리자의 마지막 기기라 거절됐다(묶음 5) — 연결은 그대로.
                    if code == Some("last_admin")
                        && s.revoke_req.as_ref().is_some_and(|r| r.sent)
                        && other.is_none()
                    {
                        if let Some(r) = s.revoke_req.take() {
                            let _ = r.tx.send(Err(crate::Error::LastAdmin));
                        }
                        continue;
                    }
                    let answer = ref_less_answer(code, other.as_ref().map(|(c, _, _)| c), &frame);
                    if let Some(a) = answer {
                        if let Some((_, r, _)) = other.take() {
                            let rate = a == ControlAnswer::RateLimited;
                            let _ = r.send(a);
                            // 초대 발급 상한은 이 요청만의 거절이다 — 연결을 끊는 rate_limited 로 처리하지 않는다.
                            if rate {
                                continue;
                            }
                        }
                    }
                }
                if t == Some("device.revoked") {
                    if let Some(r) = s.revoke_req.take() {
                        let _ = r.tx.send(Ok(()));
                    } else {
                        // 요청하지 않은 폐기 — 관리자가 끊었거나 내 다른 기기에서 조직을 나갔다(묶음 5). 로컬 지움으로.
                        let _ = s.inbound.send(crate::Inbound::RemovedFromAccount { by: removed_by(&frame), at: removed_at(&frame) }).await;
                    }
                    tracing::info!("기기 폐기됨 — 다시 접속하지 않는다");
                    let _ = ws.close(None).await;
                    return End::Revoked;
                }
                if register_sent {
                    if let Some(answer) = register_answer(&frame) {
                        if let Some((_, tx)) = register.take() {
                            let _ = tx.send(answer);
                        }
                        register_sent = false;
                        continue;
                    }
                }
                match handle_frame(s, &mut ws, frame, &mut inflight, &mut waiting, &mut directory_requested, &mut dir_seen, &ack_tx).await {
                    Ok(()) => {}
                    Err(end) => return end,
                }
                let out: Vec<String> = s.out_frames.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default();
                for f in out {
                    if !send_text(&mut ws, f).await {
                        return End::AfterReady;
                    }
                }
            }
            Some(f) = frame_rx.recv() => {
                let _arm = ArmTimer::start("frame_out");
                if !send_text(&mut ws, f).await {
                    return End::AfterReady;
                }
            }
            Some(id) = ack_rx.recv() => {
                let _arm = ArmTimer::start("ack");
                let Some(f) = ack_frame(s, unreadable_ack, &id) else {
                    continue;
                };
                if !send_text(&mut ws, f).await {
                    return End::AfterReady;
                }
                // 남겨 둔 MLS 평문은 ack 를 보낸 뒤 지운다. 7일(배달 보관)보다 오래된 것도 같이.
                if let Some(m) = s.mls.as_deref() {
                    use openmls_traits::OpenMlsProvider as _;
                    let old = s.clock.now().0 - 7 * 86_400_000;
                    if let Err(e) = m.provider.storage().drop_opened(&id, Some(old)) {
                        tracing::warn!(error = %e, "연 평문 지우기 실패");
                    }
                    m.provider.scrub();
                }
            }
            Some((mut c, r)) = s.control.recv(), if other.is_none() && name_sent.is_none() => {
                let _arm = ArmTimer::start("control");
                // #1104: own_live_items 를 모르는 relay 에는 push.live.items 를 싣지 않는다(옛 relay 는 모르는 칸을 거절).
                if let Control::PushLive { items, waits, dialog, .. } = &mut c {
                    *items &= flags.live_items;
                    // #1749 같은 까닭으로 own_live_waits 를 모르는 relay 엔 push.live.waits 를 싣지 않는다.
                    *waits &= flags.live_waits;
                    // #2325 own_live_dialog 도 같다.
                    *dialog &= flags.live_dialog;
                }
                // 요청자가 이미 포기했으면 보내지 않는다. 큐를 기다리지 않는다(연결이 살아 있으면 바로).
                if !r.is_closed() && matches!(c, Control::PushLive { .. }) && !flags.live {
                    // #882: own_live 를 모르는 relay 에는 보내지 않는다(모르는 프레임).
                    let _ = r.send(ControlAnswer::Refused);
                } else if !r.is_closed() {
                    if !send_text(&mut ws, c.frame().to_string()).await {
                        return End::AfterReady;
                    }
                    if matches!(c, Control::Link { req: None, .. } | Control::DirectoryList) {
                        let _ = r.send(ControlAnswer::Done);
                    } else {
                        other = Some((c, r, Instant::now()));
                    }
                }
            }
            () = tokio::time::sleep_until(pace_at.map_or_else(Instant::now, Instant::from_std)), if pace_at.is_some() => {
                let _arm = ArmTimer::start("own_pace");
                if !send_paced(&mut ws, s, &my_device).await {
                    return End::AfterReady;
                }
            }
            Some(o) = s.own_stream.recv() => {
                let _arm = ArmTimer::start("own_stream");
                // own 을 모르는 relay 면 버린다(옛 relay 는 모르는 프레임을 거절).
                if matches!(o, OwnOut::Paced) {
                    if !flags.own {
                        own_pace(s).clear();
                    } else if !send_paced(&mut ws, s, &my_device).await {
                        return End::AfterReady;
                    }
                    continue;
                }
                let frame = match &o {
                    OwnOut::Trouble => trouble_frame(&s.trouble, flags.own, flags.alert_trouble),
                    OwnOut::Undelivered => {
                        undelivered_frame(&s.undelivered, flags.own, flags.alert_undelivered)
                    }
                    OwnOut::Waiting => waiting_frame(&s.waiting, flags.own, flags.alert_waiting),
                    OwnOut::MacBackSent => mac_back_frame(
                        &s.mac_back_sent,
                        flags.own,
                        flags.alert_mac_back,
                        "mac_back_sent",
                    ),
                    OwnOut::MacBackLaunch => mac_back_frame(
                        &s.mac_back_launch,
                        flags.own,
                        flags.alert_mac_back,
                        "mac_back_launch",
                    ),
                    _ if !flags.own => None,
                    OwnOut::Paced => None,
                    OwnOut::Alert(_) => own_alert_frame(false, flags.alert_kinds),
                    OwnOut::UsageAlert => own_alert_frame(true, flags.alert_kinds),
                    OwnOut::Live(l) => {
                        flags
                            .live
                            .then(|| own_live_frame(l, flags.live_items, flags.live_waits, flags.live_dialog))
                    }
                };
                if let Some(f) = frame {
                    if !send_text(&mut ws, f).await {
                        return End::AfterReady;
                    }
                }
            }
            Some(f) = s.typing.recv() => {
                let _arm = ArmTimer::start("typing");
                if !send_text(&mut ws, f.to_string()).await {
                    return End::AfterReady;
                }
            }
            Some(f) = s.avatar_get.recv() => {
                let _arm = ArmTimer::start("avatar_get");
                if !f.done.is_closed() {
                    tasks.avatar_gets.push(tokio::spawn(crate::files::avatar_fetch(files_ctx.clone(), f)));
                }
            }
            Some(op) = s.history_ops.recv() => {
                let _arm = ArmTimer::start("history_op");
                use crate::files::HistoryOp;
                match op {
                    HistoryOp::Put { to_device, key, plain, done } => {
                        if !flags.history {
                            // 옛 relay 는 for_device 를 모른다 — 보통 첨부로 예약되기 전에 여기서 끊는다(코어가 '서버' 실패로).
                            let _ = done.send(Err(crate::Error::Relay("unsupported".into())));
                        } else if !done.is_closed() {
                            tasks.history.push(tokio::spawn(crate::files::history_put(
                                files_ctx.clone(), to_device, key, plain, done,
                            )));
                        }
                    }
                    HistoryOp::Get { blob, key, max_plain, done } => {
                        if !done.is_closed() {
                            tasks.history.push(tokio::spawn(crate::files::history_get(
                                files_ctx.clone(), blob, key, max_plain, done,
                            )));
                        }
                    }
                    HistoryOp::Fetched { blob_id } => {
                        let f = serde_json::json!({"t": "blob.fetched", "blob_id": blob_id});
                        if !send_text(&mut ws, f.to_string()).await {
                            return End::AfterReady;
                        }
                    }
                }
            }
            Some(r) = s.register.recv(), if register.is_none() => {
                let _arm = ArmTimer::start("register");
                if !r.1.is_closed() {
                    register = Some(r);
                }
            }
            Some((leave, tx)) = s.revoke.recv(), if s.revoke_req.is_none() => {
                let _arm = ArmTimer::start("revoke");
                // 요청자가 이미 포기했으면(시간 초과) 보내지 않는다.
                if !tx.is_closed() {
                    let upto = s.store.last_seq().ok().flatten();
                    let left = upto.map_or(0, |q| s.store.len_upto(q).unwrap_or(0));
                    s.revoke_req = Some(RevokeReq { leave, tx, upto, left, moved: Instant::now(), sent: false });
                }
            }
            _ = pace.tick() => {
                let _arm = ArmTimer::start("pace");
                // #537: 보낸 send 에 답이 없다(잃은 응답·ref 없는 오류) — 연결이 살아 있어도 큐가 영원히 멈추지 않게.
                if let Some(f) = inflight.as_ref().filter(|f| f.sent.elapsed() >= s.config.send_ack_wait) {
                    tracing::warn!(msg_id = f.msg_id, "send inflight timeout — 다시 접속해 다시 보낸다");
                    let _ = ws.close(None).await;
                    return End::Unanswered;
                }
                // 대상 지정 폐기를 기다리는 동안은 큐를 멈춘다 — 응답이 ref 없는 error 로 오는 다른 프레임과 섞이지 않게(#339).
                tasks.reap();
                // §5c: 큰 Handshake 올리기가 끝났다 — 실패면 쥔 Commit 을 버리고 다시 봉인(세 번이면 그 행을 실패로).
                let blob_t = ArmTimer::start("pace/blob");
                if mls_up.as_ref().is_some_and(|(_, h)| h.is_finished()) {
                    if let (Some((bseq, h)), Some(m)) = (mls_up.take(), s.mls.as_deref()) {
                        if !h.await.unwrap_or(false) {
                            if let Err(e) = blob_up_failed(s, m, bseq, &mut blob_fails).await {
                                return e;
                            }
                        }
                    }
                }
                // §5c: blob 칸을 받아 채웠다 — 평소 길로(받지 못했으면 버리고, group Commit 이면 commit_fail).
                if blob_get.as_ref().is_some_and(|(_, h)| h.is_finished()) {
                    if let Some((job, h)) = blob_get.take() {
                        let filled = h.await.ok().flatten();
                        let r = match (job, filled, s.mls.as_deref()) {
                            (BlobJob::Deliver { held, group_seq, .. }, Some(f), _) => {
                                deliver(s, &ack_tx, f, held, group_seq).await
                            }
                            (BlobJob::Deliver { message, .. }, None, _) => {
                                blob_get_failed(&mut ws, &ack_tx, &message).await
                            }
                            // #2225 받아 채운 큰 GroupInfo — 그 행이 차례일 때 쓰게 받아 둔다(다른 행의 boot 를 건드리지 않게).
                            (BlobJob::GroupInfo { seq, .. }, Some(f), Some(_)) => {
                                if boot.as_ref().is_some_and(|b| b.seq() == seq && b.parks()) {
                                    boot = None;
                                }
                                parked.remove(&seq);
                                if let Ok(mut a) = s.rejoin_answers.lock() {
                                    a.insert(seq, f);
                                }
                                Ok(())
                            }
                            // 못 받았다 — 예전엔 로그 없이 행을 지워 다음에 붙을 때 처음부터였다. 물러섰다 다시 묻는다.
                            (BlobJob::GroupInfo { seq, .. }, _, _) => {
                                match rejoin_no_info(s, seq, "blob").await {
                                    Ok(b) => {
                                        if boot.as_ref().is_some_and(|x| x.seq() == seq) {
                                            boot = Some(b);
                                        } else {
                                            parked.insert(seq, b);
                                        }
                                        Ok(())
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                        };
                        if let Err(e) = r {
                            return e;
                        }
                    }
                }
                if blob_get.is_none() {
                    if let Some(job) = s.blob_jobs.lock().ok().and_then(|mut j| j.pop_front()) {
                        let (v, root) = match &job {
                            BlobJob::Deliver { message, .. } => (message.clone(), "/body"),
                            BlobJob::GroupInfo { frame, .. } => (frame.clone(), ""),
                        };
                        // 큰 GroupInfo 받기는 상한을 둔다(#2225 — 끝나지 않으면 그 행이 영영 「받는 중」). 받은 글의 칸은 그대로.
                        let cap = matches!(job, BlobJob::GroupInfo { .. }).then_some(GROUP_INFO_FETCH_MAX);
                        let ctx = files_ctx.clone();
                        let h = tokio::spawn(async move {
                            let fill = crate::mls_blob::fill(ctx, v, root);
                            match cap {
                                Some(d) => tokio::time::timeout(d, fill).await.ok().flatten(),
                                None => fill.await,
                            }
                        });
                        blob_get = Some((job, h));
                    }
                }
                drop(blob_t);
                if s.epoch_moved.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    release_group_backoffs(s, &mut boot, &mut parked);
                }
                release_joined_backoffs(s, &mut boot, &mut parked);
                release_self_waits(s, &mut boot, &mut parked);
                release_kp_waits(s, &mut boot, &mut parked);
                release_duty_waits(s, &mut boot, &mut parked);
                // 이번 차례의 행(hosted 11-04 C) — 물러선 행이 없으면 맨 앞 그대로, 있으면 그 대상만 건너뛴다.
                let cur = pick_row(
                    s,
                    &boot,
                    &mut parked,
                    [inflight.as_ref().map(|f| f.seq), tasks.upload.as_ref().map(|(q, _)| *q)],
                    mls_up.as_ref().map(|(q, _)| *q),
                );
                // #1546 밀린 것을 다 받았다고 알릴 때인가 — 답을 기다리는 것도, 지금 나갈 차례인 것도 없이 [`BACKLOG_QUIET`]
                // 동안 조용했다. 물러선 행(다시 들기 1분 등)은 기다리지 않는다(영영 막지 않게).
                if backlog_held {
                    let now = Instant::now();
                    let row_idle = match (cur.as_ref(), boot.as_ref()) {
                        (None, None | Some(Boot::Backoff { .. } | Boot::Welcome { .. })) => true,
                        (Some(i), Some(Boot::Backoff { seq, until, .. } | Boot::Welcome { seq, until })) => {
                            *seq == i.seq && *until > now
                        }
                        _ => false,
                    };
                    let idle = row_idle
                        && waiting.is_empty()
                        && inflight.is_none()
                        && blob_get.is_none()
                        && mls_up.is_none()
                        && tasks.upload.is_none()
                        && !kp_unconfirmed
                        && ack_rx.is_empty()
                        && s.blob_jobs.lock().is_ok_and(|j| j.is_empty())
                        && s.unacked_rows.lock().is_ok_and(|u| u.is_empty())
                        // 코어가 앞서 넘긴 것을 다 꺼냈다(꺼낸 뒤의 ack 는 위 ack_rx 로 본다).
                        && s.inbound.capacity() == s.inbound.max_capacity();
                    if !idle {
                        quiet_since = None;
                        quiet_swept = false;
                    } else if quiet_since.get_or_insert(now).elapsed() >= BACKLOG_QUIET && quiet_swept {
                        backlog_held = false;
                        if s.inbound.send(Inbound::BacklogDone).await.is_err() {
                            return End::Shutdown;
                        }
                    }
                }
                if let Some(i) = cur.as_ref() {
                    if i.kind == "mls_blob" {
                        if mls_up.is_none() {
                            let (ctx, seq, max) = (files_ctx.clone(), i.seq, s.config.mls_inline_max);
                            let hold = s.hold_mls_up.clone();
                            let h = tokio::spawn(async move {
                                while hold.load(std::sync::atomic::Ordering::SeqCst) {
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                }
                                crate::mls_blob::upload(ctx, seq, max).await
                            });
                            mls_up = Some((i.seq, h));
                        }
                        continue;
                    }
                }
                // 큐 맨 앞이 첨부 올리기면 그것을 먼저(순서 유지) — 다 올리면 같은 행이 send 로 바뀐다.
                // 프로필 사진(묶음 15 §2)도 같다 — 올리는 동안은 아무것도 보내지 않는다(뒤의 지우기가 PUT 보다 먼저 가지 않게).
                let head = match cur.as_ref() {
                    Some(i) if matches!(i.kind.as_str(), "upload" | "avatar" | "org_avatar") => {
                        Some((i.seq, i.kind != "upload", i.kind == "org_avatar"))
                    }
                    _ => None,
                };
                // 폐기·나가기(#1087): 큐가 비기를 기다리지 않고 받은 때의 큐 끝까지 나갔거나 그 행이 막혔으면 보낸다. 맨 앞이
                // 첨부·사진·MLS 준비여도 탄다 — 그래서 그 갈래들보다 앞. 답을 기다리는 send·제어 요청이 없을 때만(ref 없는 답이
                // 섞이지 않게).
                let held = s.held_pending.load(std::sync::atomic::Ordering::SeqCst);
                let wait = s.config.revoke_flush_wait;
                // 요청자가 기다리기를 그만둔(시간 넘김) 안 보낸 요청은 이 접속 안에서도 치운다 — 남으면 다음 폐기·이름 바꾸기가 막힌다.
                if s.revoke_req.as_ref().is_some_and(|r| !r.sent && r.tx.is_closed()) {
                    s.revoke_req = None;
                }
                let due = match s.revoke_req.as_mut() {
                    Some(r) if !r.sent && !r.tx.is_closed() && inflight.is_none() && other.is_none() => {
                        revoke_due(r, &s.store, held, wait).map(|left| (r.leave, left))
                    }
                    _ => None,
                };
                if let Some((leave, left)) = due {
                    if left > 0 {
                        tracing::info!(left, "폐기 — 큐가 줄지 않아 남은 행을 두고 보낸다");
                    }
                    // 자기 폐기는 이 기기 자신이 서명한 증명을 싣는다(§12-11 ⓐ — 옛 뿌리 자신의 증명 길). 나가기는
                    // 내 기기 전부라 증명 없음.
                    let frame = if leave {
                        json!({"t": "member.leave"})
                    } else {
                        let me = s.config.keys.device_id();
                        json!({"t": "device.revoke", "proof": crate::keys::revoke_proof(
                            &s.config.keys,
                            &s.config.server_name,
                            me.as_str(),
                            s.clock.now(),
                        )})
                    };
                    if let Some(r) = s.revoke_req.as_mut() {
                        r.sent = true;
                    }
                    if !send_text(&mut ws, frame.to_string()).await {
                        return End::AfterReady;
                    }
                    continue;
                }
                if tasks.avatar_put.is_some() {
                    // 사진 PUT 이 끝날 때까지 큐를 멈춘다.
                } else if let Some((seq, true, org)) = head {
                    tasks.avatar_put = Some(tokio::spawn(crate::files::avatar_upload(files_ctx.clone(), seq, org)));
                } else if let Some((seq, false, _)) = head {
                    if tasks.upload.is_none() {
                        let h = tokio::spawn(crate::files::upload(files_ctx.clone(), seq));
                        tasks.upload = Some((seq, h));
                    }
                } else if inflight.is_none() && other.is_none() {
                    if s.unheld.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        tracing::info!("받지 않기를 풂 — 다시 접속해 그동안 받지 않은 글을 받는다");
                        return End::AfterReady;
                    }
                    if let Some(m) = s.mls.as_deref() {
                        // #821: pace 가 부하 때 오래 걸리면 어느 일인지 가른다(ARM_SLOW 넘을 때만 warn).
                        let rejoin_t = ArmTimer::start("pace/rejoin_asked");
                        if let Err(e) = rejoin_asked(s, m).await {
                            return e;
                        }
                        drop(rejoin_t);
                        let duty_t = ArmTimer::start("pace/duties_updates");
                        due_duties(s, m);
                        due_rejoin_lost(s, m);
                        let updates = due_updates(s, m);
                        drop(duty_t);
                        if updates {
                            let _t = ArmTimer::start("pace/redrive_stalled");
                            match redrive_stalled(s, m).await {
                                Ok(false) => {}
                                // 풀렸다 — 멈춘 동안 ack 하지 않은 Handshake 를 relay 에서 다시 받는다.
                                Ok(true) => return End::AfterReady,
                                Err(e) => return e,
                            }
                        }
                    }
                    let cur = cur.map(|i| i.seq);
                    let head_t = ArmTimer::start("pace/mls_head");
                    match mls_head(s, &mut ws, &mut boot, &mut parked, cur).await {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(()) => return End::AfterReady,
                    }
                    drop(head_t);
                    let _flush_t = ArmTimer::start("pace/flush");
                    match flush_one(s, &mut ws, cur).await {
                        Ok(Some(f)) => inflight = Some(f),
                        Ok(None) => {
                            if !register_sent
                                && register.as_ref().is_some_and(|r| !r.1.is_closed())
                                && s.store.len().is_ok_and(|n| n == 0)
                            {
                                let code = register.as_ref().map(|r| r.0.clone()).unwrap_or_default();
                                if !send_text(&mut ws, json!({"t": "device.register", "code": code}).to_string()).await {
                                    return End::AfterReady;
                                }
                                register_sent = true;
                            }
                        }
                        Err(()) => return End::AfterReady,
                    }
                }
            }
            () = s.wake.notified() => {
                let _arm = ArmTimer::start("wake");
                // 큐가 생겼다 — 다음 pace 틱에 보낸다(간격 유지).
            }
            () = s.probe.notified() => {
                let _arm = ArmTimer::start("probe");
                // #1033: 사용자가 뭔가 했다(보내기·네트워크 바뀜) — 지금 붙어 있는지 바로 본다. 답이 `pong_timeout` 안에 없으면
                // sweep 이 끊음으로(아래 pong_overdue).
                if !ws.probe().await {
                    return End::AfterReady;
                }
            }
            _ = ping.tick() => {
                let _arm = ArmTimer::start("ping");
                if last_rx.elapsed() >= s.config.idle_timeout {
                    tracing::info!("서버 응답 없음 — 다시 접속");
                    let _ = ws.close(None).await;
                    return End::AfterReady;
                }
                // 앱 ping 은 Ws 의 ping task 가 보낸다(hosted 11-04 E).
            }
            _ = sweep.tick() => {
                // #1546 조용해진 뒤의 sweep — 이 갈래 끝에서 표시한다(아래에서 행이 생기면 다음 pace 가 다시 잰다).
                let quiet_before = quiet_since.is_some();
                let _arm = ArmTimer::start("sweep");
                // 차례가 된 못 엶 보고 하나(새 글부터, 틈·시간당 상한 안에서).
                let report = s
                    .unreadable_queue
                    .lock()
                    .ok()
                    .and_then(|mut q| q.next(Instant::now()));
                if let Some(id) = report {
                    if let Ok(mut u) = s.unreadable_acks.lock() {
                        u.remove(&id);
                    }
                    let f = json!({"t": "delivered_ack", "msg_id": id, "unreadable": true});
                    if !send_text(&mut ws, f.to_string()).await {
                        return End::AfterReady;
                    }
                }
                // sweep 은 250ms 마다 — 기한이 그보다 짧아도(시험) 보통 틱을 멈춤으로 보지 않게 1초 바닥.
                let stalled = last_sweep.elapsed() > s.config.pong_timeout.max(Duration::from_secs(1));
                last_sweep = Instant::now();
                if !stalled && ws.pong_overdue(s.config.pong_timeout) {
                    tracing::info!("ping 에 답 없음 — 다시 접속");
                    let _ = ws.close(None).await;
                    return End::AfterReady;
                }
                if other
                    .as_ref()
                    .is_some_and(|(_, r, at)| r.is_closed() || at.elapsed() >= CONTROL_WAIT)
                {
                    // 결과를 모른다 — 요청자는 Unreachable(보낸 쪽이 닫혔거나, 여기서 버려 닫힘), 다음 디렉터리가 알려 준다.
                    if let Some((Control::Link { req: Some(q), .. }, _, _)) = other.take() {
                        gave_up_links.push_back((q, Instant::now()));
                    }
                }
                if name_sent.as_ref().is_some_and(|(_, at)| at.elapsed() >= NAME_WAIT) {
                    name_sent = None;
                }
                // #490 ⑦: 관리 요청·기기 등록·폐기가 없을 때만 보낸다 — 그들의 ref 없는 답과 섞이지 않게.
                if other.is_none() && name_sent.is_none() && s.revoke_req.is_none() && register.is_none() {
                    if let Some(n) = name_due.take() {
                        let mut f = json!({"t": "device.name", "name": n.0});
                        if let Some(os) = &n.1 {
                            f["os"] = json!(os);
                        }
                        if !send_text(&mut ws, f.to_string()).await {
                            return End::AfterReady;
                        }
                        name_sent = Some((n, Instant::now()));
                    }
                }
                // 받을 첨부(동시 DOWNLOADS_AT_ONCE 개).
                tasks.reap();
                if tasks.downloads.len() < crate::files::DOWNLOADS_AT_ONCE {
                    if let Ok(all) = s.store.downloads() {
                        for d in all {
                            if tasks.downloads.len() >= crate::files::DOWNLOADS_AT_ONCE {
                                break;
                            }
                            let key = (d.msg_id.clone(), d.idx);
                            let now = Instant::now();
                            if tasks.downloads.iter().any(|(k, _)| *k == key)
                                || tried.get(&key).is_some_and(|(_, at)| now < *at)
                            {
                                continue;
                            }
                            let n = tried.get(&key).map_or(0, |(n, _)| *n) + 1;
                            tried.insert(key.clone(), (n, now + crate::files::download_backoff(n)));
                            let h = tokio::spawn(crate::files::download(files_ctx.clone(), d));
                            tasks.downloads.push((key, h));
                        }
                    }
                }
                // g025g A7-b: 디렉터리 답이 끝내 안 오면 잡아 둔 것을 지금 디렉터리로 처리한다(거부하지 않음).
                if !dir_seen && waiting.front().is_some_and(|w| w.before_dir.is_some() && w.since.elapsed() >= DIR_FIRST_WAIT) {
                    tracing::warn!("이 접속의 디렉터리가 {}초 안에 오지 않음 — 잡아 둔 deliver 를 처리", DIR_FIRST_WAIT.as_secs());
                    dir_seen = true;
                    if let Err(end) = release_before_dir(s, &mut ws, &mut waiting, &mut directory_requested, &ack_tx).await {
                        return end;
                    }
                }
                // 디렉터리를 기다려도 모르는 기기면 거부.
                while let Some(w) = waiting.front() {
                    if w.before_dir.is_some() || w.since.elapsed() < s.config.unknown_device_wait {
                        break;
                    }
                    let w = waiting.pop_front().expect("front 있음");
                    if reject(s, &ack_tx, w.message, RejectReason::BadSignature).await.is_err() {
                        return End::Shutdown;
                    }
                }
                if quiet_before {
                    quiet_swept = true;
                }
            }
        }
    }
}

/// 연결 루프 갈래 하나에 걸린 시간(hosted 11-04 E). 1초를 넘으면 warn 한 줄 — 갈래가 오래 걸리면 그동안 ping 이 못 나가고
/// relay 가 90초 유휴로 끊는다. 어느 갈래인지 찾아 spawn_blocking 으로 빼려고 잰다.
struct ArmTimer {
    name: &'static str,
    start: std::time::Instant,
}

/// [`ArmTimer`] 가 warn 하는 문턱.
const ARM_SLOW: Duration = Duration::from_secs(1);

impl ArmTimer {
    fn start(name: &'static str) -> Self {
        Self {
            name,
            start: std::time::Instant::now(),
        }
    }
}

impl Drop for ArmTimer {
    fn drop(&mut self) {
        let took = self.start.elapsed();
        if took >= ARM_SLOW {
            tracing::warn!(
                arm = self.name,
                ms = took.as_millis() as u64,
                "연결 루프 갈래가 오래 걸림"
            );
        }
    }
}

/// `device.register` 를 보낸 뒤 그 답인 프레임이면 결과. `error` 는 ref 없는 `handle_taken`·`protocol` 만 답으로 본다.
fn register_answer(frame: &Value) -> Option<crate::Result<DeviceRegistered>> {
    let str_of = |k: &str| frame.get(k).and_then(Value::as_str);
    match str_of("t")? {
        "device.registered" => Some(Ok(DeviceRegistered {
            user: str_of("user")?.to_owned(),
            device_id: str_of("device_id")?.to_owned(),
        })),
        "error" if str_of("ref").is_none() => match str_of("code")? {
            "handle_taken" => Some(Err(Error::HandleTaken)),
            "protocol" => Some(Err(Error::Relay("protocol".into()))),
            _ => None,
        },
        _ => None,
    }
}

async fn recv_json_or_end(ws: &mut Ws) -> Option<Value> {
    recv_json(&mut ws.rx).await
}

/// 큐 맨 앞을 하나 보낸다. `send` 면 응답을 기다릴 (seq, msg_id) 를 돌려준다.
fn now_secs(s: &Shared) -> u64 {
    u64::try_from(s.clock.now().0 / 1000).unwrap_or(0)
}

/// 지금 디렉터리의 잎 자격 보기.
fn dir_view(s: &Shared) -> crate::keys::DirView {
    let d = s.directory.read().map(|d| d.clone()).unwrap_or(Value::Null);
    crate::keys::DirView::new(&d, &s.config.server_name).with_former(&s.store)
}

/// 큐 맨 앞 send 행의 MLS 그룹 준비 단계(묶음 22 §7 '처음 보내기'). 한 번에 하나 — 그 행이 나가야 다음 행.
enum Boot {
    /// `key_packages.claim` 을 보냈다. `add_only` 면 그룹은 있고(시작은 됨) Add 만 남았다.
    Claiming {
        seq: i64,
        since: Instant,
        add_only: bool,
        /// 빈 답으로 다시 가져온 횟수(물러섬 길이).
        tries: u32,
    },
    /// `start` 를 보냈다 — ack 면 Add Commit.
    Starting {
        seq: i64,
        msg_id: String,
        gid: Vec<u8>,
        kps: Vec<openmls::prelude::KeyPackage>,
    },
    /// Add Commit 을 보냈다 — ack 면 merge.
    Committing {
        seq: i64,
        msg_id: String,
        gid: Vec<u8>,
    },
    /// group 변경 행(만들기·add)의 KeyPackage 를 가져오는 중.
    GClaiming {
        seq: i64,
        since: Instant,
        tries: u32,
    },
    /// group 만들기 `start` 를 보냈다 — ack 면 처음 멤버를 넣는 create Commit(§12-22).
    GStarting {
        seq: i64,
        msg_id: String,
        gid: String,
        kps: Vec<openmls::prelude::KeyPackage>,
    },
    /// 상대가 먼저 시작했다(`epoch_taken`) — Welcome 을 기다린다. external commit 으로 들어가는 길은 조각 h.
    Welcome { seq: i64, until: Instant },
    /// `group_info.get` 을 보냈다 — 답이 오면 external commit 으로 다시 들어간다(§5a·§5b).
    /// `fetching` 은 답이 큰 GroupInfo(§5c)라 따로 받아 오는 중 — 받기가 끝날 때까지 다시 묻지 않는다(#2225: 30초 뒤 다시
    /// 물어 같은 행의 받기 작업이 겹치던 것).
    Rejoin {
        seq: i64,
        since: Instant,
        fetching: bool,
    },
    /// 실패 — 이때까지 다시 하지 않는다(claim 하루 상한을 아끼려고). `tries` 는 빈 KeyPackage 답 횟수.
    Backoff {
        seq: i64,
        until: Instant,
        tries: u32,
        /// KeyPackage 가져오기 상한(relay `rate_limited` + `until`)으로 물러섬이면 다시 될 시각(unix ms, 0.2.5 다시 보기 — 화면
        /// 기다림 까닭 `rate_limited`). 그 밖의 물러섬은 `None`.
        limited: Option<i64>,
    },
}

impl Boot {
    fn seq(&self) -> i64 {
        match self {
            Self::Claiming { seq, .. }
            | Self::GClaiming { seq, .. }
            | Self::GStarting { seq, .. }
            | Self::Starting { seq, .. }
            | Self::Committing { seq, .. }
            | Self::Welcome { seq, .. }
            | Self::Rejoin { seq, .. }
            | Self::Backoff { seq, .. } => *seq,
        }
    }
    /// GroupInfo 답(또는 큰 GroupInfo 받기)을 아직 기다리나. 이 동안 그 행은 **자기 대상만** 막는다(#2225).
    fn awaiting(&self, wait: Duration) -> bool {
        matches!(self, Self::Rejoin { since, fetching, .. } if *fetching || since.elapsed() < wait)
    }
    /// 그 행이 차례가 아닌 동안 맡겨 둘 수 있는 단계 — 물러섬과 GroupInfo 기다림. GroupInfo 답은 그룹 id 로 그 행을 찾으니
    /// ([`rejoin_ask_gid`]) 다른 행이 사이에 나가도 섞이지 않는다. 그 밖의 단계(claim·start·Commit 답)는 답에 행을 가릴 값이
    /// 없거나 짧게 끝나, 그대로 그 행이 쥔다.
    fn parks(&self) -> bool {
        matches!(self, Self::Backoff { .. } | Self::Rejoin { .. })
    }
    fn msg_id(&self) -> Option<&str> {
        match self {
            Self::Starting { msg_id, .. }
            | Self::Committing { msg_id, .. }
            | Self::GStarting { msg_id, .. } => Some(msg_id),
            _ => None,
        }
    }
}

const BOOT_BACKOFF: Duration = Duration::from_secs(60);
/// 다시 들어가기를 만들지 못했을 때 첫 기다림([`rejoin_with`] — 두 배씩 [`BOOT_BACKOFF`] 까지).
const REJOIN_RETRY_FIRST: Duration = Duration::from_secs(2);
/// 한 그룹의 다시 들어가기가 같은 까닭으로 잇달아 안 되는 동안의 기록([`Shared::rejoin_waiting`]).
#[derive(Debug, Clone)]
pub struct RejoinWait {
    /// 그 까닭이 가는 상태와 오래 기다리는지([`crate::mls_conn::RejoinFail::plan`]) — 까닭이 다른 갈래로 바뀌면 새로 센다.
    plan: (crate::mls_store::GroupState, bool),
    /// 이 까닭으로 처음 못 만든 때(ms).
    since: i64,
    /// 이 까닭으로 잇달아 못 만든 횟수.
    count: u32,
    /// 코어에 알려 둔 대화 주소(알린 상태는 `plan.0`).
    told: Option<String>,
}

/// 다시 들어가기를 이만큼 잇달아 못 만들면 그 대화에 상태를 알린다(#1479 — 2+4+8초 물러선 뒤의 네 번째, 못 여는 Welcome 을
/// 기다리는 30초와 같은 틈). 다시 묻기는 그 뒤로도 그대로 이어진다.
const REJOIN_STATE_AFTER: u32 = 4;
const CLAIM_WAIT: Duration = Duration::from_secs(30);
/// 큰 GroupInfo(§5c)를 받아 오는 상한 — 넘으면 못 받은 것으로 보고 물러섰다 다시 묻는다(#2225).
const GROUP_INFO_FETCH_MAX: Duration = Duration::from_secs(120);
const WELCOME_WAIT: Duration = Duration::from_secs(60);

/// Handshake 머리(보내는 나 → 그 행의 받는 주소).
fn boot_head<'a>(s: &'a Shared, to: &'a str, msg_id: &'a str) -> crate::mls_conn::Head<'a> {
    crate::mls_conn::Head {
        keys: &s.config.keys,
        from: s.me_address.as_str(),
        to,
        msg_id,
        now: s.clock.now(),
    }
}

/// 그 행의 평문과 받는 **사람** 주소(Handshake 는 사람 단위 — 세션 slug 를 뗀다, relay §6).
fn head_plain(s: &Shared, seq: i64) -> Option<(Value, String)> {
    let Ok(Some(Some(p))) = s.store.plain_of(seq) else {
        return None;
    };
    let v: Value = serde_json::from_str(&p).ok()?;
    let to = v.pointer("/to/address")?.as_str()?;
    let person = to.split_once('/').map_or(to, |(p, _)| p).to_owned();
    Some((v, person))
}

/// 그 행이 다른 사람에게 가는 글인가(기기 단위 일·내 기기 앞·그룹 글이 아님).
fn person_row(s: &Shared, seq: i64) -> bool {
    head_plain(s, seq).is_some_and(|(p, person)| {
        p.get("kind").and_then(Value::as_str) != Some(TASK_KIND)
            && !person.starts_with('+')
            && user_part(&person) != s.config.user
    })
}

fn new_msg_id(s: &Shared) -> Option<String> {
    use lodelai_effects::IdGen as _;
    lodelai_effects::UlidGen::new(s.clock.clone(), s.rng.clone())
        .try_next_ulid()
        .ok()
}

/// [`crate::RelayClient::send_waits`] 를 바꾸고, 바뀌었으면 깨운다.
fn set_send_waits(s: &Shared, w: Vec<crate::SendWait>) {
    let changed = s.send_waits.lock().is_ok_and(|mut g| {
        let changed = *g != w;
        *g = w;
        changed
    });
    if changed {
        s.send_waits_changed.notify_one();
    }
}

/// 그룹 epoch 가 움직였을 때 물러서 있던 **그룹 변경 행**(다시 들기 행 빼고)의 `Boot::Backoff` 를 지금으로 당긴다. 그 사이
/// 남의 Commit 으로 이미 이뤄졌을 수 있다(같은 사람 add — [`add_already_done`]). 안 당기면 claim `rate_limited`(600초)·
/// Commit 만들기 실패(60초) 물러섬이 끝날 때까지 그 그룹의 뒤 글·파일이 조용히 쥐인다(g025 11-04 Crew2).
fn release_group_backoffs(
    s: &Shared,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
) {
    let now = Instant::now();
    let group_change = |seq: i64| {
        rejoin_row_gid(s, seq).is_none()
            && head_plain(s, seq)
                .is_some_and(|(p, _)| p.get("kind").and_then(Value::as_str) == Some("group"))
    };
    for b in boot.iter_mut().chain(parked.values_mut()) {
        if let Boot::Backoff { seq, until, .. } = b {
            if *until > now && group_change(*seq) {
                *until = now;
            }
        }
    }
}

/// 받은 Welcome 으로 1:1·내 기기 그룹이 생겼을 때(#839) 그 대화로 가는 물러선 send 행의 `Boot::Backoff` 를 지금으로 당긴다 —
/// 그룹이 있으니 다음 차례에 보통 보내기로 간다(빈 KeyPackage 답·시작 실패 물러섬이 끝날 때까지 기다리지 않게).
/// 잎 자격 없는 내 다른 기기를 기다리는 첫 물러섬(알림시험 흔들림 (a)) — 두 배씩 [`SELF_WAIT_MAX`] 까지.
const SELF_WAIT_FIRST: Duration = Duration::from_secs(2);
const SELF_WAIT_MAX: Duration = Duration::from_secs(30);

/// 디렉터리에 이 기기 말고 내 기기가 있다(폐기 안 됨 — 확인 전 포함).
fn other_own_device(s: &Shared) -> bool {
    use crate::mls_rules::Directory as _;
    let me = s.config.keys.device_id();
    dir_view(s)
        .devices(&s.config.user)
        .iter()
        .any(|d| d.device_id != me.as_str())
}

/// 내 기기 대화 첫 글이 기다리는 내 다른 기기 하나와 그 까닭(화면 칸 `wait_device`). 확인 전(`pending`)이 하나라도 있으면
/// 그쪽(사람이 할 일이 있다), 없으면 확인된(`trusted`) 기기. 그 안에서는 `added_at` 이 가장 이른 것. 폐기·피어 표에 없는 기기는
/// 고르지 않는다 — 없으면 `None`(까닭은 `Opening` 그대로).
fn own_device_wait(s: &Shared) -> Option<(crate::SendWaitReason, String)> {
    use crate::mls_rules::Directory as _;
    use crate::outbox::Trust;
    let me = s.config.keys.device_id();
    let peers = s.store.peers().unwrap_or_default();
    let mut devs = dir_view(s).devices(&s.config.user);
    devs.retain(|d| d.device_id != me.as_str());
    devs.sort_by(|a, b| (a.added_ms, &a.device_id).cmp(&(b.added_ms, &b.device_id)));
    let trust = |id: &str| peers.iter().find(|p| p.device_id == id).map(|p| p.trust);
    let first = |t: Trust| {
        devs.iter()
            .find(|d| trust(&d.device_id) == Some(t))
            .map(|d| d.device_id.clone())
    };
    first(Trust::Pending)
        .map(|d| (crate::SendWaitReason::OwnDeviceUnconfirmed, d))
        .or_else(|| first(Trust::Trusted).map(|d| (crate::SendWaitReason::OwnDeviceNotReady, d)))
}

/// 내 다른 기기를 기다리며 물러선 내 기기 대화 send 행([`Shared::self_wait`]) 중, 새 디렉터리로 받을 기기(잎 자격)가 생긴 것을
/// 지금으로 당긴다. 내 다른 기기가 모두 빠졌으면 전부 당긴다(혼자 시작).
fn release_kp_waits(
    s: &Shared,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
) {
    if !s
        .kp_release
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    let seqs: std::collections::HashSet<i64> = match s.kp_waits.lock() {
        Ok(mut w) => std::mem::take(&mut *w),
        Err(_) => return,
    };
    if !seqs.is_empty() {
        tracing::info!(
            n = seqs.len(),
            "KeyPackage 가 생겼을 신호 — 물러선 행을 지금 다시"
        );
        pull_backoffs(boot, parked, Instant::now(), |q| seqs.contains(&q));
    }
}

/// 로그용 그룹 id 앞 8자(같은 판에서 어느 그룹인지 가르기 — 설계 리뷰).
fn gid8(gid: &[u8]) -> String {
    // 그룹(group) gid 는 글자, 1:1·self 는 바이트 — 글자가 아니면 앞 4바이트 16진.
    match std::str::from_utf8(gid) {
        Ok(t) => t.chars().take(8).collect(),
        Err(_) => gid.iter().take(4).map(|b| format!("{b:02x}")).collect(),
    }
}

/// #1517 디렉터리를 받았다 — 「산 기기 아님」 확인을 기다리며 물러선 빼기 행을 지금 다시 본다.
fn release_duty_waits(
    s: &Shared,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
) {
    let seqs: std::collections::HashSet<i64> = match s.duty_wake.lock() {
        Ok(mut w) => std::mem::take(&mut *w),
        Err(_) => return,
    };
    if !seqs.is_empty() {
        pull_backoffs(boot, parked, Instant::now(), |q| seqs.contains(&q));
    }
}

/// #1517 relay 가 시킨 `remove_device` 를 Commit 으로 만들어도 되나 — 받는 쪽과 같은 규칙([`crate::mls_rules::RuleCtx::remove_blocked`])
/// 을 이번 접속에서 받은 디렉터리로 본다([`crate::duty_guard`]). `Ok(true)` 면 만든다. `Ok(false)` 면 만들지 않는다 — 물러섰거나
/// (`boot` 가 `Backoff`) 행을 버렸다(`boot` 가 `None`). 연결에 못 쓰면 `Err`.
async fn duty_remove_ok(
    s: &Shared,
    ws: &mut Ws,
    boot: &mut Option<Boot>,
    seq: i64,
    gid: &str,
    members: &[String],
    device: &str,
) -> Result<bool, ()> {
    use crate::duty_guard::Step;
    let live = {
        let dir = dir_view(s);
        crate::mls_rules::RuleCtx {
            views: Default::default(),
            dir: &dir,
            members,
            expect_sender: None,
            keep_as: None,
            push_opened: false,
            group: None,
        }
        .remove_blocked(device, false)
    };
    let step = match s.duty_guard.lock() {
        Ok(mut g) => g.step(gid, device, seq, live, Instant::now()),
        Err(_) => return Ok(false),
    };
    let wait = |boot: &mut Option<Boot>| {
        *boot = Some(Boot::Backoff {
            seq,
            until: Instant::now() + DUTY_DIR_WAIT,
            tries: 0,
            limited: None,
        });
    };
    match step {
        Step::Commit => Ok(true),
        Step::Wait => {
            wait(boot);
            Ok(false)
        }
        Step::Ask => {
            tracing::info!(
                gid,
                device,
                "빼라는 기기가 내 디렉터리엔 산 기기 — 디렉터리를 다시 묻는다(#1517)"
            );
            if !send_text(ws, json!({"t": "directory.list"}).to_string()).await {
                return Err(());
            }
            wait(boot);
            Ok(false)
        }
        Step::Drop(why) => {
            tracing::warn!(gid, device, ?why, "relay 가 시킨 빼기를 하지 않음(#1517)");
            let _ = s.store.remove(seq);
            *boot = None;
            let first = s
                .duty_guard
                .lock()
                .is_ok_and(|mut g| g.audit_once(gid, device, why));
            if first {
                emit(
                    s,
                    Inbound::DutyRefused {
                        group: gid.to_owned(),
                        subject: device.to_owned(),
                        why,
                    },
                )
                .await
                .map_err(|_| ())?;
            }
            Ok(false)
        }
    }
}

/// [`duty_remove_ok`] 가 디렉터리 답을 기다리며 물러서는 길이 — 답이 오면 [`release_duty_waits`] 가 먼저 당긴다.
const DUTY_DIR_WAIT: Duration = Duration::from_secs(30);

/// [`release_kp_waits`] 가 당길 행으로 적는다(받을 기기 KeyPackage 없음 물러섬).
///
/// self 그룹 시작(`self_start`)은 빼고 물러섬 그대로 둔다 — 내 다른 기기도 붙자마자 self 그룹을 시작하므로, 당기면 두 기기의
/// 시작이 같은 순간에 겹쳐 하나가 stale_epoch 로 서고 그 뒤 글이 묶인다(mls_e2e 내_다른_기기_세션_앞_요청은… 6번에 1번). 기다리는
/// 동안 상대가 먼저 만들면 group_info 로 이미 있음을 보고 그만둔다(예전 길).
fn note_kp_wait(s: &Shared, seq: i64) {
    let self_start = head_plain(s, seq)
        .is_some_and(|(p, _)| p.get("task").and_then(Value::as_str) == Some("self_start"));
    if self_start {
        return;
    }
    if let Ok(mut w) = s.kp_waits.lock() {
        w.insert(seq);
    }
}

/// 디렉터리의 내 기기(id, online)가 지난번과 다르면 [`Shared::kp_release`] — 승인·다시 붙음으로 KeyPackage 가 막 올라왔을 수 있다.
/// 내 항목이 없는 프레임(directory.update 의 다른 사람 몫)은 보지 않는다.
fn note_own_devices(s: &Shared, frame: &Value) {
    let me = format!("{}@{}", s.config.user, s.config.server_name);
    let Some(mine) = frame
        .get("people")
        .and_then(Value::as_array)
        .and_then(|ps| {
            ps.iter()
                .find(|p| p["address"].as_str() == Some(me.as_str()))
        })
    else {
        return;
    };
    let mut now: Vec<(String, bool)> = mine["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| Some((d["device_id"].as_str()?.to_owned(), d["online"] == true)))
        .collect();
    now.sort();
    let changed = s
        .own_devices_seen
        .lock()
        .is_ok_and(|mut seen| seen.replace(now.clone()).is_some_and(|old| old != now));
    if changed {
        s.kp_release
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn release_self_waits(
    s: &Shared,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
) {
    if !s
        .self_wait_dir
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    let seqs: Vec<i64> = match s.self_wait.lock() {
        Ok(w) if !w.is_empty() => w.iter().copied().collect(),
        _ => return,
    };
    let dir = dir_view(s);
    let me = s.config.keys.device_id();
    // 기다리던 내 기기가 빠져 이 기기 하나뿐이면 혼자 시작하러 바로 당긴다(물러섬 상한까지 기다리지 않게).
    let alone = !other_own_device(s);
    let ready: std::collections::HashSet<i64> = seqs
        .into_iter()
        .filter(|q| {
            alone
                || head_plain(s, *q).is_some_and(|(_, to)| {
                    let c = crate::mls_conn::conv(
                        &s.config.user,
                        to.split('@').next().unwrap_or_default(),
                    );
                    !crate::mls_conn::claim_targets(&dir, &c, me.as_str()).is_empty()
                })
        })
        .collect();
    if let Ok(mut w) = s.self_wait.lock() {
        // 끝난 행(나감·지움)도 같이 덜어 낸다.
        w.retain(|q| !ready.contains(q) && s.store.get(*q).is_ok_and(|i| i.is_some()));
    }
    if !ready.is_empty() {
        pull_backoffs(boot, parked, Instant::now(), |q| ready.contains(&q));
    }
}

fn release_joined_backoffs(
    s: &Shared,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
) {
    let joined: std::collections::HashSet<Vec<u8>> = match s.pair_joined.lock() {
        Ok(mut j) if !j.is_empty() => std::mem::take(&mut *j),
        _ => return,
    };
    pull_backoffs(boot, parked, Instant::now(), |seq| {
        head_plain(s, seq).is_some_and(|(p, to)| joined_send_row(&s.config.user, &p, &to, &joined))
    });
}

/// 방금 생긴 그룹(`joined`)의 대화로 가는 1:1·내 기기 send 행인가 — 그룹 글·기기 단위 일(task)·다른 대화는 아니다.
fn joined_send_row(
    me: &str,
    plain: &Value,
    to: &str,
    joined: &std::collections::HashSet<Vec<u8>>,
) -> bool {
    !crate::is_group_message(plain)
        && plain.get("kind").and_then(Value::as_str) != Some(TASK_KIND)
        && joined.contains(&crate::mls_conn::conv(me, to.split('@').next().unwrap_or_default()).gid)
}

/// 물러선(`Boot::Backoff`, 아직 안 끝난) 행 중 `hit` 인 것의 기다림을 `now` 로 당긴다. 다른 단계·끝난 물러섬은 그대로.
fn pull_backoffs(
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
    now: Instant,
    hit: impl Fn(i64) -> bool,
) {
    for b in boot.iter_mut().chain(parked.values_mut()) {
        if let Boot::Backoff { seq, until, .. } = b {
            if *until > now && hit(*seq) {
                *until = now;
            }
        }
    }
}

/// 이번 차례에 다룰 행(hosted 11-04 C — 대상별 차례). 큐는 하나지만, 맨 앞이 물러서 있으면(그룹 `stale_epoch` 물러섬·
/// `Boot::Backoff`) 그 행의 대상(peer·그룹 주소)만 막고 **다른 대상**의 첫 행으로 간다. 같은 대상 안의 순서는 그대로다.
///
/// - 보내고 답을 기다리는 행·올리는 중인 첨부(`busy`), 진행 중인 boot(맡겨 둘 수 없는 단계 — [`Boot::parks`])는 그 행 그대로
///   — 답을 그 행에 맞춰 받는다.
/// - **불변식(#2225)**: 답을 기다리는 행도 자기 대상만 막고, 기다리는 행은 반드시 까닭과 함께 센다. GroupInfo 답을 기다리는
///   다시 들기 행([`Boot::awaiting`])과 올리는 중인 큰 Handshake(`uploading`)가 그렇다 — 예전엔 둘 다 큐 전체를 쥐었다.
/// - 물러선 행이 없으면 맨 앞(예전과 같다). 다시 붙은 뒤 첫 디렉터리 전도 맨 앞 — 연결 전체의 기다림은 모두를 막는다
///   (디렉터리 없이 봉인하면 낡은 기기 목록으로 간다).
/// - 대상 없는 물러선 행·프로필 사진(`avatar`·`org_avatar`)은 넘지 않는다(앞뒤 순서가 뜻이 있다). 큰 Handshake(`mls_blob`)는
///   그 그룹 안의 순서만 뜻이 있어 그 그룹만 막는다(대상 없는 것만 넘지 않음).
fn pick_row(
    s: &Shared,
    boot: &Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
    busy: [Option<i64>; 2],
    uploading: Option<i64>,
) -> Option<outbox::Item> {
    for q in busy.into_iter().flatten() {
        if let Ok(Some(i)) = s.store.get(q) {
            return Some(i);
        }
    }
    if let Some(b) = boot.as_ref().filter(|b| !b.parks()) {
        if let Ok(Some(i)) = s.store.get(b.seq()) {
            return Some(i);
        }
    }
    let mut order = s.store.order().ok()?;
    // 보내고 pong 을 기다리는 답 없는 행은 다시 고르지 않는다([`settle_unacked`]).
    if let Ok(u) = s.unacked_rows.lock() {
        order.retain(|r| !u.iter().any(|(q, _)| *q == r.seq));
    }
    // #888 이 기기가 승인 전이면 아무것도 보내지 않는다 — 쌓인 보낸 글은 모두 '이 기기 확인되면 감'으로 기다린다(조용히 멈추지
    // 않게). 승인되면 디렉터리가 풀고 그대로 흘린다.
    if s.held_pending.load(std::sync::atomic::Ordering::SeqCst) {
        let waits = order
            .iter()
            .filter_map(|r| {
                Some(crate::SendWait {
                    msg_id: r.msg_id.clone()?,
                    to: r.peer.clone()?,
                    reason: crate::SendWaitReason::ThisDeviceUnconfirmed,
                    until: None,
                    device: None,
                })
            })
            .collect();
        set_send_waits(s, waits);
        return None;
    }
    parked.retain(|q, _| order.iter().any(|r| r.seq == *q));
    if let Ok(mut a) = s.rejoin_answers.lock() {
        a.retain(|q, _| order.iter().any(|r| r.seq == *q));
    }
    let now = Instant::now();
    let backoff_until = |b: &Boot| match b {
        Boot::Backoff { until, .. } => Some(*until),
        _ => None,
    };
    // 상한 물러섬(relay `rate_limited` + `until`)이면 다시 될 시각(unix ms).
    let limited_until = |b: &Boot| match b {
        Boot::Backoff { until, limited, .. } if now < *until => *limited,
        _ => None,
    };
    // 내 기기 기다림의 그 기기(한 번만 센다).
    let own: std::cell::OnceCell<Option<(crate::SendWaitReason, String)>> =
        std::cell::OnceCell::new();
    // 기다리면 그 까닭(상한이면 다시 될 시각 동반).
    let waiting = |r: &outbox::QueueRow| -> Option<(crate::SendWaitReason, Option<i64>)> {
        let seq = r.seq;
        // #2225 올리는 중인 큰 Handshake 와 그 뒤에 줄 선 큰 Handshake — 그 그룹만 막는다.
        if uploading.is_some_and(|u| u == seq || r.kind == "mls_blob") {
            let why = if rejoin_row_gid(s, seq).is_some() {
                crate::SendWaitReason::GroupRejoin
            } else {
                crate::SendWaitReason::GroupChange
            };
            return Some((why, None));
        }
        // #2225 GroupInfo 답(큰 것은 받아 오기)을 기다리는 다시 들기 행 — 물러섬이 아니어도 기다림이다. 다시 들기 신호가 와도
        // 답이 올 때까지는 다시 묻지 않으니 아래 신호 갈래보다 앞.
        let awaiting = boot
            .iter()
            .chain(parked.get(&seq))
            .any(|b| b.seq() == seq && b.awaiting(s.config.group_info_wait));
        if awaiting {
            let why = if r.peer.as_deref().is_some_and(|p| p.starts_with('+')) {
                crate::SendWaitReason::GroupRejoin
            } else {
                crate::SendWaitReason::Opening
            };
            return Some((why, None));
        }
        let stale = s
            .row_wait
            .lock()
            .is_ok_and(|w| w.get(&seq).is_some_and(|(_, until)| now < *until));
        let backing_off = boot
            .iter()
            .chain(parked.get(&seq))
            .filter(|b| b.seq() == seq)
            .filter_map(backoff_until)
            .any(|until| now < until);
        // #1733 내 external commit 이 확정을 기다리는 그룹의 행 — 물러섬이 아니어도 기다림이다. 여기서 세지 않으면 그 행이 틱마다
        // 다시 뽑혀 다른 대상의 글까지 멈추고 화면에 까닭이 안 실린다.
        if waits_rejoin_result(
            r.peer.as_deref(),
            || rejoin_row_gid(s, seq).is_some(),
            |g| rejoin_unsettled(s, g),
        ) {
            return Some((crate::SendWaitReason::GroupRejoin, None));
        }
        if !stale && !backing_off {
            return None;
        }
        // 1:1·내 기기 그룹의 다시 들기 일도 신호가 왔으면 기다리지 않는다(#1531 — 옛 기기 자리가 빠졌다는 relay 알림).
        if !stale
            && task_rejoin_gid(s, seq)
                .is_some_and(|g| s.rejoin_now.lock().is_ok_and(|n| n.contains(&g)))
        {
            return None;
        }
        let rejoin = rejoin_row_gid(s, seq);
        // 다시 들기 행은 무엇으로 물러섰든(external commit 의 stale_epoch 포함) 다시 들기 기다림이다.
        if let Some(g) = &rejoin {
            // 물러섬 중 다시 들기 신호가 왔으면 기다리지 않는다(#599 ② — mls_head 가 받아 바로 다시 한다).
            if !stale && s.rejoin_now.lock().is_ok_and(|n| n.contains(g)) {
                return None;
            }
            return Some((crate::SendWaitReason::GroupRejoin, None));
        }
        // 내 KeyPackage 가져오기 상한(0.2.5 다시 보기): 그룹 변경·1:1 열기 어느 쪽이든 상대 탓이 아니다 — 그룹 변경
        // 기다림보다 앞(순서: offline > rate_limited > group_change > peer_not_ready).
        let limited = boot
            .iter()
            .chain(parked.get(&seq))
            .filter(|b| b.seq() == seq)
            .find_map(limited_until);
        if let Some(until) = limited {
            return Some((crate::SendWaitReason::RateLimited, Some(until)));
        }
        // 그룹 행의 Boot 물러섬(KeyPackage·Commit 만들기 다시)도 그룹 변경 기다림이다 — '상대 기기 준비'는 1:1 열기만.
        if stale || r.peer.as_deref().is_some_and(|p| p.starts_with('+')) {
            return Some((crate::SendWaitReason::GroupChange, None));
        }
        // 내 기기 대화 첫 글이 내 다른 기기를 기다린다(순서: group_change·group_rejoin > own_device_* > peer_not_ready).
        if s.self_wait.lock().is_ok_and(|w| w.contains(&seq)) {
            if let Some((why, _)) = own.get_or_init(|| own_device_wait(s)) {
                return Some((*why, None));
            }
        }
        Some((crate::SendWaitReason::Opening, None))
    };
    let set_waits = |w: Vec<crate::SendWait>| set_send_waits(s, w);
    let first = order.first().map(|r| r.seq);
    let no_dir = s.mls.is_some() && s.directory.read().map_or(true, |d| d.is_null());
    let reasons: Vec<Option<(crate::SendWaitReason, Option<i64>)>> = if no_dir {
        Vec::new()
    } else {
        order.iter().map(waiting).collect()
    };
    if reasons.iter().all(Option::is_none) {
        set_waits(Vec::new());
        return s.store.get(first?).ok().flatten();
    }
    // 막힌 대상 → 까닭. 그 대상의 뒤 행도 같은 까닭으로 기다린다.
    let mut blocked: std::collections::HashMap<&str, (crate::SendWaitReason, Option<i64>)> =
        std::collections::HashMap::new();
    let mut waits = Vec::new();
    let mut pick = None;
    let mut stop = false;
    // 그룹 다시 들기 행을 이미 본 대상(#2225) — 처음 것만 막힌 같은 대상 행을 넘는다.
    let mut rejoin_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (r, why) in order.iter().zip(&reasons) {
        let group_rejoin = r.peer.as_deref().is_some_and(|p| p.starts_with('+'))
            && rejoin_row_gid(s, r.seq).is_some();
        let first_rejoin = group_rejoin && r.peer.as_deref().is_some_and(|p| rejoin_seen.insert(p));
        let barrier = matches!(r.kind.as_str(), "avatar" | "org_avatar")
            || (r.kind == "mls_blob" && r.peer.is_none());
        let why = match (why, r.peer.as_deref()) {
            (Some(w), Some(p)) if !barrier => {
                blocked.entry(p).or_insert(*w);
                Some(*w)
            }
            (Some(_), _) => {
                stop = true;
                None
            }
            // §1-10 ③: 그 대상의 1:1 다시 들기 일은 막힌 같은 대상 행(다시 든 뒤 보낼 글)을 넘는다 — 넘지 못하면 서로 기다린다.
            (None, Some(_)) if task_rejoin_row(s, r.seq) => None,
            // #1745: 걷고 새로 드는 group 의 다시 들기 행도 같다 — 그 전부터 큐에 있던 그 그룹 글(다시 들기 기다림)이 앞에 있으면,
            // 그 글은 이 행이 끝나야 나가고 이 행은 그 글 뒤에 줄 서서 서로 기다린다. 걷은 뒤([`Shared::rejoin_redo`])와 그 행이
            // 낸 external commit 이 결과를 기다리는 동안([`Shared::rejoining`] — 봉인한 행을 보낼 차례)만 넘는다. 물러선 다시
            // 들기 행 뒤의 겹친 다시 들기 행까지 넘기면 external commit 이 둘 나간다(#599 ②) — 그때는 두 표시가 다 없다.
            (None, Some(p))
                if matches!(
                    blocked.get(p),
                    Some((crate::SendWaitReason::GroupRejoin, _))
                ) && rejoin_row_gid(s, r.seq).is_some_and(|g| rejoin_in_hand(s, &g)) =>
            {
                None
            }
            // #2225: 그 그룹의 첫 다시 들기 행은 **다시 들기가 아닌 까닭**으로 막힌 같은 그룹 행(결과를 기다리는 내 Commit 뒤의
            // 변경·`stale_epoch` 물러섬)도 넘는다 — 뒤처진 그룹에서 그 행들은 다시 든 뒤에야 풀리는데, 다시 들기 행이 그 뒤에
            // 줄 서면 서로 기다린다(1:1 의 §1-10 ③ 과 같은 규칙). 다시 들기 기다림으로 막힌 것은 위 #1745 규칙 그대로.
            (None, Some(p))
                if first_rejoin
                    && blocked
                        .get(p)
                        .is_some_and(|(w, _)| !matches!(w, crate::SendWaitReason::GroupRejoin)) =>
            {
                None
            }
            (None, Some(p)) => blocked.get(p).copied(),
            (None, None) => None,
        };
        if let (Some((w, until)), Some(id), Some(p)) = (why, r.msg_id.as_ref(), r.peer.as_ref()) {
            waits.push(crate::SendWait {
                msg_id: id.clone(),
                to: p.clone(),
                reason: w,
                until,
                device: matches!(
                    w,
                    crate::SendWaitReason::OwnDeviceUnconfirmed
                        | crate::SendWaitReason::OwnDeviceNotReady
                )
                .then(|| own.get().cloned().flatten().map(|(_, d)| d))
                .flatten(),
            });
        }
        if stop || pick.is_some() || why.is_some() {
            continue;
        }
        if barrier && !blocked.is_empty() {
            stop = true;
            continue;
        }
        pick = Some(r.seq);
        if barrier {
            stop = true;
        }
    }
    set_waits(waits);
    pick.and_then(|q| s.store.get(q).ok().flatten())
}

/// 큐 맨 앞이 MLS 로 봉인할 send 행이면 그룹을 준비해 봉인한다. `true` 면 flush_one 이 그대로 보낸다, `false` 면 이번엔 보내지 않음.
async fn mls_head(
    s: &Shared,
    ws: &mut Ws,
    boot: &mut Option<Boot>,
    parked: &mut std::collections::HashMap<i64, Boot>,
    seq: Option<i64>,
) -> Result<bool, ()> {
    let Some(m) = s.mls.as_deref() else {
        return Ok(true);
    };
    let Some(Ok(Some(item))) = seq.map(|q| s.store.get(q)) else {
        return Ok(true);
    };
    // 빈 frame = 아직 봉인 안 함, box = 옛 행(§7 다시 봉인).
    if item.kind != "send" || !(item.frame.is_empty() || item.frame.contains(r#""enc":"box""#)) {
        return Ok(true);
    }
    if boot.as_ref().is_some_and(|b| b.seq() != item.seq) {
        // 물러선 행의 boot 는 맡겨 두고(그 행이 다시 차례가 되면 이어서), 진행 중이던 것은 버린다(그 행이 빠졌다).
        if let Some(b) = boot.take().filter(Boot::parks) {
            parked.insert(b.seq(), b);
        }
    }
    if boot.is_none() {
        *boot = parked.remove(&item.seq);
    }
    // 물러서 있던 다시 들기 행에 그 그룹의 다시 들기 신호가 왔다 — 기다리지 않고 지금(#599 ②).
    if matches!(boot, Some(Boot::Backoff { .. })) {
        if let Some(gid) = rejoin_row_gid(s, item.seq).or_else(|| task_rejoin_gid(s, item.seq)) {
            if s.rejoin_now.lock().is_ok_and(|mut n| n.remove(&gid)) {
                *boot = None;
            }
        }
    }
    if s.row_wait.lock().is_ok_and(|w| {
        w.get(&item.seq)
            .is_some_and(|(_, until)| Instant::now() < *until)
    }) {
        return Ok(false);
    }
    // 잎 자격은 디렉터리로 본다 — 첫 디렉터리 전엔 준비하지 않는다(받을 기기가 없다고 잘못 실패시키지 않게).
    if s.directory.read().map_or(true, |d| d.is_null()) {
        return Ok(false);
    }
    let Some((plain, to)) = head_plain(s, item.seq) else {
        return Ok(true);
    };
    // pair·self 의 기기 단위 일(duty·주기 Update — 이 크레이트가 넣은 행).
    if plain.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
        return task_head(s, ws, m, boot, &item, &plain).await;
    }
    // 그룹(묶음 16·22 h): 응용 메시지·만들기·add.
    if crate::is_group_message(&plain) {
        return group_head(s, ws, m, boot, &item, &plain).await;
    }
    let to_user = to.split('@').next().unwrap_or_default().to_owned();
    let c = crate::mls_conn::conv(&s.config.user, &to_user);
    let group = crate::mls_conn::load(m, &c.gid);
    // #2222 닫혔던 1:1(로컬 그룹의 상대 잎이 모두 디렉터리의 산 기기가 아님). 상대가 디렉터리에 없으면(떠난 채) relay 로 보내 보지
    // 않고 여기서 실패로 끝낸다. 상대가 돌아와 받을 기기가 있으면 봉하기 전에 relay 에 그 그룹이 있는지 먼저 묻는다 — 없으면
    // [`rejoin_with`] 가 로컬 그룹을 걷어 이 글이 처음 열기로 그대로 나가고(실패로 끝나지 않게), 있으면 지금처럼 봉한다.
    if let Some(g) = group.as_ref() {
        let dir = dir_view(s);
        if crate::mls_conn::pair_peer_gone(&dir, &c, g, &s.config.user) {
            if !dir.users().contains(&to_user) {
                tracing::info!("닫힌 1:1 — 상대가 디렉터리에 없다. 보내지 않고 실패로(#2222)");
                fail_row(s, &item, "unroutable").await;
                return Ok(false);
            }
            let reachable =
                !crate::mls_conn::claim_targets(&dir, &c, s.config.keys.device_id().as_str())
                    .is_empty();
            let probed = s
                .pair_probe
                .lock()
                .ok()
                .and_then(|p| p.get(&c.gid).copied());
            let fresh = matches!(probed, Some((None, at)) if at.elapsed() < PAIR_PROBE_FRESH);
            if reachable && !fresh {
                // 그 대화의 다시 들기 행이 이미 줄에 있으면(내가 물은 행이든, 진짜 다시 들기든) 그 결과를 기다린다. 없을 때만
                // 새로 묻고 **그 행**을 묻는 중으로 적는다.
                if pair_rejoin_seq(s, &c.gid).is_none() {
                    tracing::info!(
                        "닫혔던 1:1 의 상대가 돌아옴 — 봉하기 전에 relay 에 그 그룹이 있는지 물음(#2222)"
                    );
                    enqueue_rejoin(s, m, &crate::mls_conn::header_of(&c.gid));
                    if let Ok(mut p) = s.pair_probe.lock() {
                        match pair_rejoin_seq(s, &c.gid) {
                            Some(q) => p.insert(c.gid.clone(), (Some(q), Instant::now())),
                            None => p.remove(&c.gid),
                        };
                    }
                }
                *boot = Some(Boot::Backoff {
                    seq: item.seq,
                    until: Instant::now() + Duration::from_secs(1),
                    tries: 0,
                    limited: None,
                });
                return Ok(false);
            }
        }
    }
    // 0.2.6 §1-10 ③: 로컬에 그룹이 없는 1:1 인데 relay 에 그 대화가 이미 있다(시작이 epoch_taken 으로 거절되고 Welcome 도 안 옴
    // — 이 기기가 상태를 잃음). 새 시작을 거듭하지 않고(Sending 멈춤의 원인) 스스로 다시 든 뒤 보낸다. 이 행은 물러서 있어
    // 다시 들기 행이 먼저 돈다.
    if group.is_none() && c.kind == crate::mls::Kind::Pair {
        let welcome_over =
            matches!(boot, Some(Boot::Welcome { until, .. }) if Instant::now() >= *until);
        let waiting_rejoin =
            matches!(boot, Some(Boot::Backoff { .. })) && pair_rejoin_queued(s, &c.gid);
        if let Some(ask) = pair_send_rejoin(welcome_over, waiting_rejoin) {
            if ask {
                tracing::info!(
                    "1:1 이 relay 에 있는데 그룹이 없다 — 스스로 다시 든 뒤 보냄(§1-10 ③)"
                );
                enqueue_rejoin(s, m, &crate::mls_conn::header_of(&c.gid));
            }
            *boot = Some(Boot::Backoff {
                seq: item.seq,
                until: Instant::now() + Duration::from_secs(2),
                tries: 0,
                limited: None,
            });
            return Ok(false);
        }
    }
    // 시작은 됐는데 Add 가 안 된 pair(Commit 이 거절됐거나 아직 확정 전) — Add 만 다시. 내 기기 그룹(self)도 잎이 나 하나인데
    // 들일 내 다른 기기가 있으면 같다(#490 — 그대로 봉인하면 받을 잎 없이 나가 내 다른 맥의 세션 앞 요청이 사라진다).
    let add_only = group.as_ref().is_some_and(|g| {
        g.members().count() < 2
            && match c.kind {
                crate::mls::Kind::Pair => true,
                crate::mls::Kind::SelfDevices => !crate::mls_conn::claim_targets(
                    &dir_view(s),
                    &c,
                    s.config.keys.device_id().as_str(),
                )
                .is_empty(),
                crate::mls::Kind::Group => false,
            }
    });
    if let (Some(mut g), false) = (group, add_only) {
        *boot = None;
        match crate::mls_conn::seal_app(m, &s.config.keys, &mut g, &plain) {
            Ok(frame) => {
                if let Err(e) = s.store.reseal(item.seq, &frame) {
                    tracing::warn!(error = %e, "봉인 저장 실패");
                    return Ok(false);
                }
                count_sent(s, m, &c.gid);
                return Ok(true);
            }
            // 프레임 상한을 넘는다 — 다시 해도 같다(#315). 그 행을 실패로.
            Err(crate::mls::Error::Rejected("frame_too_large")) => {
                let msg_id = item.msg_id.clone().unwrap_or_default();
                let _ = s.store.remove(item.seq);
                let _ = s
                    .inbound
                    .send(Inbound::Nack {
                        msg_id,
                        reason: "too_large".into(),
                        until: None,
                    })
                    .await;
                return Ok(false);
            }
            Err(e) => {
                tracing::warn!(error = %e, "MLS 봉인 실패 — 잠시 뒤 다시");
                *boot = Some(Boot::Backoff {
                    seq: item.seq,
                    until: Instant::now() + BOOT_BACKOFF,
                    tries: 0,
                    limited: None,
                });
                return Ok(false);
            }
        }
    }
    match boot {
        Some(Boot::Backoff { until, .. } | Boot::Welcome { until, .. })
            if Instant::now() < *until =>
        {
            return Ok(false)
        }
        Some(Boot::Claiming { since, .. }) if since.elapsed() < CLAIM_WAIT => return Ok(false),
        Some(Boot::Starting { .. } | Boot::Committing { .. }) => return Ok(false),
        _ => {}
    }
    let targets =
        crate::mls_conn::claim_targets(&dir_view(s), &c, s.config.keys.device_id().as_str());
    if targets.is_empty() {
        if c.kind == crate::mls::Kind::Pair {
            // 상대에게 잎 자격 있는 기기가 없다(모르는 사람 포함) — relay 의 unroutable 과 같은 실패로 알린다.
            tracing::warn!("받을 기기가 없다 — 실패 처리");
            let msg_id = item.msg_id.clone().unwrap_or_default();
            let _ = s.store.remove(item.seq);
            let _ = s
                .inbound
                .send(Inbound::Nack {
                    msg_id,
                    reason: "unroutable".into(),
                    until: None,
                })
                .await;
            return Ok(false);
        }
        // 내 다른 기기가 디렉터리에 있는데 아직 잎 자격이 없다(확인 전·방금 확인해 서명이 아직 안 실림) — 혼자 시작하면 받을
        // 잎이 없어 relay 가 unroutable 로 버린다. 실패로 바꾸지 않고 만료까지 기다린다(2초부터 두 배, 상한 30초). 그 기기의
        // 잎 자격이 생기면 [`release_self_waits`] 가 바로 당긴다.
        if c.kind == crate::mls::Kind::SelfDevices && other_own_device(s) {
            let tries = match boot {
                Some(Boot::Backoff { seq, tries, .. }) if *seq == item.seq => *tries,
                _ => 0,
            };
            let wait = SELF_WAIT_FIRST
                .saturating_mul(1u32 << tries.min(5))
                .min(SELF_WAIT_MAX);
            if let Ok(mut w) = s.self_wait.lock() {
                w.insert(item.seq);
            }
            *boot = Some(Boot::Backoff {
                seq: item.seq,
                until: Instant::now() + wait,
                tries: tries.saturating_add(1),
                limited: None,
            });
            return Ok(false);
        }
        // 내 기기가 이것 하나 — 혼자 시작.
        return start_boot(s, ws, m, boot, item.seq, &to, Vec::new())
            .await
            .map(|()| false);
    }
    if !send_text(
        ws,
        json!({"t": "key_packages.claim", "device_ids": targets}).to_string(),
    )
    .await
    {
        return Err(());
    }
    let tries = match boot {
        Some(Boot::Backoff { tries, .. }) => *tries,
        _ => 0,
    };
    *boot = Some(Boot::Claiming {
        seq: item.seq,
        since: Instant::now(),
        add_only,
        tries,
    });
    Ok(false)
}

/// 시작(epoch 0)을 보낸다.
async fn start_boot(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    to: &str,
    kps: Vec<openmls::prelude::KeyPackage>,
) -> Result<(), ()> {
    let to_user = to.split('@').next().unwrap_or_default();
    let c = crate::mls_conn::conv(&s.config.user, to_user);
    let backoff = Boot::Backoff {
        seq,
        until: Instant::now() + BOOT_BACKOFF,
        tries: 0,
        limited: None,
    };
    let Some(msg_id) = new_msg_id(s) else {
        *boot = Some(backoff);
        return Ok(());
    };
    let Some((_, frame)) = crate::mls_conn::start(m, &boot_head(s, to, &msg_id), &c) else {
        // #839: KeyPackage 를 가져오는 사이 상대(또는 내 다른 기기 duty)의 Welcome 으로 그 그룹이 생겼다 — 같은 gid 로 새로 만들
        // 수 없어 실패한 것이니 물러서지 않는다. 다음 차례에 그 그룹으로 보통 보낸다(60초 '보내는 중'이던 것).
        if crate::mls_conn::load(m, &c.gid).is_some() {
            tracing::info!("시작하려던 1:1 이 그 사이 Welcome 으로 생김 — 그 그룹으로 보냄");
            *boot = None;
            return Ok(());
        }
        tracing::warn!("MLS 그룹 시작 실패");
        *boot = Some(backoff);
        return Ok(());
    };
    if !send_text(ws, frame).await {
        return Err(());
    }
    *boot = Some(Boot::Starting {
        seq,
        msg_id,
        gid: c.gid,
        kps,
    });
    Ok(())
}

/// Add Commit 을 보낸다(시작 뒤, 또는 Add 만 다시).
async fn commit_boot(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    gid: Vec<u8>,
    kps: &[openmls::prelude::KeyPackage],
) -> Result<(), ()> {
    let backoff = Boot::Backoff {
        seq,
        until: Instant::now() + BOOT_BACKOFF,
        tries: 0,
        limited: None,
    };
    let to = head_plain(s, seq).map(|(_, to)| to);
    let (Some(to), Some(mut g), Some(msg_id)) = (to, crate::mls_conn::load(m, &gid), new_msg_id(s))
    else {
        *boot = Some(backoff);
        return Ok(());
    };
    // KeyPackage 를 가져오는 사이 그 기기가 스스로 들어왔으면(상대 새 기기의 다시 들기 external commit 이 먼저 확정, #806) 이미 잎이다 —
    // 다시 Add 하면 DuplicateSignatureKey 로 실패해 60초 물러서고 그동안 글이 안 나갔다. 이미 잎인 기기는 빼고, 남은 것이 없으면
    // Add 없이 다음 차례에 그대로 봉인한다.
    let leaves: std::collections::HashSet<Vec<u8>> =
        g.members().map(|mb| mb.signature_key).collect();
    let kps: Vec<openmls::prelude::KeyPackage> = kps
        .iter()
        .filter(|kp| !leaves.contains(kp.leaf_node().signature_key().as_slice()))
        .cloned()
        .collect();
    if kps.is_empty() {
        tracing::info!("들일 기기가 이미 잎이다 — Add 없이 봉인");
        *boot = None;
        return Ok(());
    }
    let Some(frame) = crate::mls_conn::add_commit(m, &boot_head(s, &to, &msg_id), &mut g, &kps)
    else {
        tracing::warn!("MLS Add Commit 실패");
        *boot = Some(backoff);
        return Ok(());
    };
    if !send_text(ws, frame).await {
        return Err(());
    }
    *boot = Some(Boot::Committing { seq, msg_id, gid });
    Ok(())
}

/// 그룹 준비에 걸린 프레임이면 처리하고 `true`(연결 루프는 다음 프레임으로).
async fn boot_frame(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    t: Option<&str>,
    frame: &Value,
) -> Result<bool, End> {
    let Some(b) = boot.as_ref() else {
        return Ok(false);
    };
    let seq = b.seq();
    let backoff = |d: Duration| {
        Some(Boot::Backoff {
            seq,
            until: Instant::now() + d,
            tries: 0,
            limited: None,
        })
    };
    match (t, b) {
        // 다시 들어가기(§5a): 받은 GroupInfo 로 external commit.
        (Some("group_info"), Boot::Rejoin { .. }) => {
            // 다른 그룹의 답이면 이 행 것이 아니다(#2225 — 연결 루프가 맡겨 둔 행에서 찾는다).
            if frame.get("group").and_then(Value::as_str) != rejoin_ask_gid(s, seq).as_deref() {
                return Ok(false);
            }
            *boot = None;
            let self_start = head_plain(s, seq).is_some_and(|(p, _)| {
                p.get("kind").and_then(Value::as_str) == Some(TASK_KIND)
                    && p.get("task").and_then(Value::as_str) == Some("self_start")
            });
            if self_start {
                self_start_with(s, ws, m, boot, seq, frame).await?;
            } else {
                rejoin_with(s, ws, m, boot, seq, frame).await?;
            }
            Ok(true)
        }
        // group 만들기·add(묶음 22 h1): 가져온 KeyPackage 로 — 만들기면 start 먼저, 아니면 바로 Commit.
        (Some("key_packages"), Boot::GClaiming { tries, .. }) => {
            let tries = *tries;
            let Some((plain, _)) = head_plain(s, seq) else {
                *boot = None;
                return Ok(true);
            };
            let gid = crate::group_io::group_context(&plain).unwrap_or_default();
            let create = plain.get("group_op").and_then(Value::as_str) == Some("create");
            // 넣을 사람(만들기 = 처음 멤버, add = 그 사람). 내 다른 기기는 고르는 것이라 빼고 본다.
            let need: Vec<String> = if create {
                plain
                    .get("subjects")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(user_part)
                    .collect()
            } else {
                plain
                    .get("subject")
                    .and_then(Value::as_str)
                    .map(user_part)
                    .into_iter()
                    .collect()
            };
            let need: Vec<String> = need.into_iter().filter(|u| *u != s.config.user).collect();
            let (kps, covered, no_device) = {
                let dir = dir_view(s);
                // 디렉터리에 기기가 하나도 없는 사람(조직에서 빠짐 등)은 기다려도 들 수 없다.
                let no_device = {
                    use crate::mls_rules::Directory as _;
                    need.iter().any(|u| dir.devices(u).is_empty())
                };
                let c = crate::mls_conn::group_conv(&dir, &gid);
                let ctx = crate::mls_rules::RuleCtx {
                    views: Default::default(),
                    dir: &dir,
                    members: &c.members,
                    expect_sender: None,
                    keep_as: None,
                    push_opened: false,
                    group: None,
                };
                let kps = crate::mls_conn::key_packages(frame, &ctx);
                let covered = crate::mls_conn::kps_cover(&dir, &kps, &need);
                (kps, covered, no_device)
            };
            // #605: 한 사람 몫이라도 없으면(아직 올리지 않았거나 디렉터리가 늦어 뺌) 빈 답처럼 물러섰다 다시 가져온다 — 그대로
            // 봉인하면 relay 가 invalid_commit 으로 거절하고, 같은 KeyPackage 로 다시 해도 같아 만들기가 실패(internal)했다.
            // 기다려도 안 될 때(기기 없는 사람은 두 번 뒤·상한)는 실패로 보인다 — '그룹에 넣을 기기가 없다'와 같은 unroutable.
            let wait = kp_wait(!kps.is_empty() && covered, no_device, tries);
            if wait == KpWait::Fail {
                tracing::warn!(
                    tries,
                    no_device,
                    "넣을 사람의 KeyPackage 가 끝내 없다 — 실패 처리"
                );
                *boot = None;
                let msg_id = plain
                    .get("msg_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let _ = s.store.remove(seq);
                if let Ok(mut k) = s.row_kps.lock() {
                    k.remove(&seq);
                }
                if create {
                    crate::mls_conn::drop_group(m, gid.as_bytes());
                }
                emit(
                    s,
                    Inbound::Nack {
                        msg_id,
                        reason: "unroutable".into(),
                        until: None,
                    },
                )
                .await?;
                return Ok(true);
            }
            if wait == KpWait::Again {
                let d =
                    Duration::from_secs(2u64.saturating_mul(1 << tries.min(5))).min(BOOT_BACKOFF);
                note_kp_wait(s, seq);
                *boot = Some(Boot::Backoff {
                    seq,
                    until: Instant::now() + d,
                    tries: tries + 1,
                    limited: None,
                });
                return Ok(true);
            }
            if create && crate::mls_conn::load(m, gid.as_bytes()).is_none() {
                if !group_start_row(s, ws, m, boot, seq, &plain, gid, kps).await {
                    return Err(End::AfterReady);
                }
            } else {
                *boot = if seal_group_commit(s, m, seq, &kps) {
                    None
                } else {
                    backoff(BOOT_BACKOFF)
                };
            }
            Ok(true)
        }
        (
            Some("key_packages"),
            Boot::Claiming {
                add_only, tries, ..
            },
        ) => {
            let add_only = *add_only;
            let tries = *tries;
            let kps = {
                let to = head_plain(s, seq).map(|(_, to)| to).unwrap_or_default();
                let c =
                    crate::mls_conn::conv(&s.config.user, to.split('@').next().unwrap_or_default());
                let dir = dir_view(s);
                let ctx = crate::mls_rules::RuleCtx {
                    views: Default::default(),
                    dir: &dir,
                    members: &c.members,
                    expect_sender: None,
                    keep_as: None,
                    push_opened: false,
                    group: None,
                };
                crate::mls_conn::key_packages(frame, &ctx)
            };
            // #1237: 청한 기기 가운데 내가 보낼 수 있는 대상이 하나도 없다(다른 조직 연락처가 나를 막음 등 — relay 가 빈 답에
            // `unroutable` 을 싣는다). 기다렸다 다시 가져오면 막음이 풀린 뒤 그 글이 간다(#923) — MLS 시작 거절과 같은
            // 조건으로 실패로 끝낸다. 대상인데 KeyPackage 만 아직 없는 사람은 이 칸 없는 빈 답이라 아래에서 기다린다.
            if frame.get("unroutable").and_then(Value::as_bool) == Some(true) && person_row(s, seq)
            {
                tracing::warn!("KeyPackage 가져오기 unroutable — 그 글을 실패로");
                if let Ok(Some(item)) = s.store.get(seq) {
                    fail_row(s, &item, "unroutable").await;
                }
                *boot = None;
                return Ok(true);
            }
            if kps.is_empty() {
                // 상대가 아직 한 번도 접속하지 않아 올린 것이 없을 수 있다(등록하면 디렉터리엔 바로 나온다) — 짧게 시작해 늘린다
                // (2·4·8…60초, (요청자, 대상) 하루 claim 상한 안).
                let d =
                    Duration::from_secs(2u64.saturating_mul(1 << tries.min(5))).min(BOOT_BACKOFF);
                tracing::info!(
                    tries,
                    "가져온 KeyPackage 가 없다 — {}초 뒤 다시",
                    d.as_secs()
                );
                note_kp_wait(s, seq);
                *boot = Some(Boot::Backoff {
                    seq,
                    until: Instant::now() + d,
                    tries: tries + 1,
                    limited: None,
                });
                return Ok(true);
            }
            let r = if add_only {
                let to = head_plain(s, seq).map(|(_, to)| to).unwrap_or_default();
                let c =
                    crate::mls_conn::conv(&s.config.user, to.split('@').next().unwrap_or_default());
                commit_boot(s, ws, m, boot, seq, c.gid, &kps).await
            } else {
                let to = head_plain(s, seq).map(|(_, to)| to).unwrap_or_default();
                start_boot(s, ws, m, boot, seq, &to, kps).await
            };
            r.map_err(|()| End::AfterReady)?;
            Ok(true)
        }
        // claim 의 rate_limited 는 ref 가 없다(§12-1) — 연결을 끊는 처리로 가지 않게.
        (Some("error"), Boot::Claiming { .. } | Boot::GClaiming { .. })
            if frame.get("ref").is_none()
                && frame.get("code").and_then(Value::as_str) == Some("rate_limited") =>
        {
            // relay 가 준 다시 될 시각(`until`, 0.2.5)으로 가른다(g025 11-04 판정): 10분 안이면 그때까지 기다림(화면은
            // group_change 기다림), 더 길면 사람이 낸 변경·1:1 처음 열기는 바로 실패로 끝낸다 — 하루 가까이 조용히 기다리지
            // 않게. 기기 일(duty)은 사람 화면이 없어 그때까지 물러선다. `until` 이 없으면(옛 relay) 600초.
            let until = frame
                .get("until")
                .and_then(Value::as_str)
                .and_then(|u| lodelai_effects::UnixMillis::parse_rfc3339(u).ok());
            let wait = until
                .map(|u| Duration::from_millis(u64::try_from(u.0 - s.clock.now().0).unwrap_or(0)));
            let task = head_plain(s, seq)
                .is_some_and(|(p, _)| p.get("kind").and_then(Value::as_str) == Some(TASK_KIND));
            match wait {
                Some(w) if w > CLAIM_LIMIT_WAIT_MAX && !task => {
                    tracing::warn!(
                        secs = w.as_secs(),
                        "KeyPackage 가져오기 상한(rate_limited) — 오래 걸려 그 변경을 실패로"
                    );
                    *boot = None;
                    if let Ok(Some(item)) = s.store.get(seq) {
                        fail_rate_limited(s, &item, until.and_then(|u| u.to_rfc3339().ok())).await;
                    }
                }
                w => {
                    let w = w
                        .unwrap_or(Duration::from_secs(600))
                        .max(Duration::from_secs(2));
                    tracing::warn!(
                        secs = w.as_secs(),
                        "KeyPackage 가져오기 상한(rate_limited) — 그때 다시"
                    );
                    *boot = backoff(w);
                    // 화면 기다림 까닭 `rate_limited`(다시 될 시각 동반, 0.2.5 다시 보기) — 시각을 모르면(옛 relay) 싣지 않는다.
                    if let Some(Boot::Backoff { limited, .. }) = boot.as_mut() {
                        *limited = until.map(|u| u.0);
                    }
                }
            }
            Ok(true)
        }
        (Some("ack" | "nack"), _) if frame.get("msg_id").and_then(Value::as_str) == b.msg_id() => {
            let ok = t == Some("ack");
            let reason = frame
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match boot.take() {
                // group start 가 받아들여졌다 — 처음 멤버를 넣는 create Commit 을 행에(§12-22).
                Some(Boot::GStarting { gid, kps, .. }) => {
                    if ok && kps.is_empty() {
                        finish_solo_create(s, seq).await?;
                    } else if ok {
                        if !seal_group_commit(s, m, seq, &kps) {
                            *boot = backoff(BOOT_BACKOFF);
                        }
                    } else if reason == "unroutable" {
                        // relay 가 연결 헤더로 그룹 켜짐을 알렸으면 이 거절은 그 gid 하나의 Conflict(남의 그룹·조건 밖 다시 만들기)
                        // — 그 행만 실패, 다른 그룹은 그대로. 켜짐을 모르면(옛 relay·터널이 헤더를 지움)
                        // 그룹을 끈 relay(22 §12-30 (a))로 보고 이 연결은 groups=false.
                        crate::mls_conn::drop_group(m, gid.as_bytes());
                        if s.groups.lock().is_ok_and(|g| *g == Some(true)) {
                            tracing::warn!("그룹 시작 unroutable — 그 gid 만 만들기 실패");
                        } else {
                            tracing::warn!(
                                "그룹 시작 unroutable — 그룹을 끈 relay 로 보고 만들기 실패"
                            );
                            groups_off(s).await;
                        }
                        if let Ok(Some(item)) = s.store.get(seq) {
                            fail_row(s, &item, "unroutable").await;
                        }
                    } else {
                        tracing::warn!(reason, "그룹 시작 거절");
                        crate::mls_conn::drop_group(m, gid.as_bytes());
                        *boot = backoff(BOOT_BACKOFF);
                    }
                }
                Some(Boot::Starting { gid, kps, .. }) => {
                    if !ok {
                        // 그 사이 상대 Welcome 으로 들어갔으면(잎 둘 이상) 그 그룹은 둔다.
                        if crate::mls_conn::load(m, &gid).is_some_and(|g| g.members().count() == 1)
                        {
                            crate::mls_conn::drop_group(m, &gid);
                        }
                        let known = m.provider.storage().conv(&gid).ok().flatten().is_some();
                        let lost = crate::mls_conn::load(m, &gid).is_none();
                        *boot = if reason == "epoch_taken" && start_taken_rejoins(lost, known) {
                            tracing::info!("1:1 시작이 epoch_taken — 전에 쓰던 대화라 바로 스스로 다시 듦(§1-10 ③)");
                            enqueue_rejoin(s, m, &crate::mls_conn::header_of(&gid));
                            Some(Boot::Backoff {
                                seq,
                                until: Instant::now() + Duration::from_secs(2),
                                tries: 0,
                                limited: None,
                            })
                        } else if reason == "epoch_taken" {
                            Some(Boot::Welcome {
                                seq,
                                until: Instant::now() + WELCOME_WAIT,
                            })
                        } else if reason == "unroutable" && person_row(s, seq) {
                            // #1237: relay 가 그 사람에게 닿을 수 없다고 거절했다(나를 막음 등) — 쥐고 다시 시도하면 막음이
                            // 풀린 뒤 그 글이 간다(#923 — 막힌 동안 보낸 글은 버린다). 응용 메시지의 unroutable 처럼 실패로 끝낸다.
                            tracing::warn!("MLS 시작 unroutable — 그 글을 실패로");
                            if let Ok(Some(item)) = s.store.get(seq) {
                                fail_row(s, &item, "unroutable").await;
                            }
                            None
                        } else {
                            tracing::warn!(reason, "MLS 시작 거절");
                            backoff(BOOT_BACKOFF)
                        };
                    } else {
                        // #1569 시작이 받아들여졌다 — 이 기기가 먼저 연 1:1·내 기기 대화의 주소를 남긴다.
                        if let Some((_, to)) = head_plain(s, seq) {
                            crate::mls_conn::remember_own_conv(m, &gid, &to);
                        }
                        if !kps.is_empty() {
                            commit_boot(s, ws, m, boot, seq, gid, &kps)
                                .await
                                .map_err(|()| End::AfterReady)?;
                        }
                    }
                }
                Some(Boot::Committing { gid, .. }) => {
                    let task = head_plain(s, seq)
                        .filter(|(p, _)| p.get("kind").and_then(Value::as_str) == Some(TASK_KIND))
                        .map(|(p, _)| {
                            p.get("task")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned()
                        });
                    let update = task.as_deref() == Some("self_update");
                    let rejoin = task.as_deref() == Some("rejoin");
                    let task = task.is_some();
                    if rejoin {
                        // external commit 은 보낼 때 이미 merge 했다 — 거절이면 그 상태를 버린다.
                        if ok {
                            // #1569 다시 든 1:1·내 기기 대화도 주소를 남긴다(group 은 함수가 거른다).
                            if let Some((_, to)) = head_plain(s, seq) {
                                crate::mls_conn::remember_own_conv(m, &gid, &to);
                            }
                            let _ = s.store.remove(seq);
                            on_rejoined(s, m, &gid).await?;
                        } else {
                            tracing::warn!(reason, "external commit 거절");
                            crate::mls_conn::drop_group(m, &gid);
                            if reason == "stale_epoch" {
                                *boot = backoff(Duration::from_secs(2));
                            } else {
                                let _ = s.store.remove(seq);
                            }
                        }
                    } else if ok {
                        if !crate::mls_conn::merge(m, &gid) {
                            tracing::warn!("MLS Commit merge 실패");
                        } else if update {
                            let _ = m
                                .provider
                                .storage()
                                .update_reset(&gid, Some(s.clock.now().0));
                        }
                        // 기기 단위 일은 이것으로 끝.
                        if task {
                            let _ = s.store.remove(seq);
                        }
                    } else {
                        tracing::warn!(
                            reason,
                            device = s.config.keys.device_id().as_str(),
                            gid = %gid8(&gid),
                            "MLS Commit 거절"
                        );
                        crate::mls_conn::clear_pending(m, &gid);
                        if task && reason != "stale_epoch" {
                            // 다시 해도 같다 — 일은 relay 가 다음 접속 때 다시 준다.
                            let _ = s.store.remove(seq);
                        } else if task {
                            // 기기 단위 일의 stale_epoch(내 두 기기가 같이 self 그룹 시작·Add 를 내 겹침): 그룹 행과 같은 물러섬 —
                            // 2초부터, epoch 가 움직이면 곧바로 풀린다(wake_stale). 60초를 통째로 기다리지 않는다. 다음 차례엔
                            // 처음부터(self 시작이면 이미 있는 그룹을 보고 그만둔다).
                            *boot = None;
                            if !stale_backoff(s, seq) {
                                // 조용한 끝 아님: relay 는 접속마다 받았던 duty 를 다시 주고(Resend::Candidate), self 시작은
                                // 접속마다 다시 줄 선다(self_start_tried 를 비움).
                                tracing::warn!(
                                    seq,
                                    "기기 단위 일 stale_epoch 상한 — 행을 빼고 다음 접속에 다시"
                                );
                                let _ = s.store.remove(seq);
                            }
                        } else if reason == "unroutable" && person_row(s, seq) {
                            // #1237: 시작과 같다 — 닿을 수 없는 사람에게 가는 글은 실패로 끝낸다.
                            tracing::warn!("MLS Commit unroutable — 그 글을 실패로");
                            if let Ok(Some(item)) = s.store.get(seq) {
                                fail_row(s, &item, "unroutable").await;
                            }
                        } else {
                            *boot = backoff(BOOT_BACKOFF);
                        }
                    }
                }
                other => *boot = other,
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// 이 relay 는 그룹을 쓰지 않는다(헤더로 몰랐는데 그룹 시작이 `unroutable`, 22 §12-30) — 다음 연결의 헤더까지 `false`.
/// 코어에 먼저 알린다(이어 오는 만들기 실패 nack 의 화면 문구가 이것을 본다).
async fn groups_off(s: &Shared) {
    if let Ok(mut g) = s.groups.lock() {
        *g = Some(false);
    }
    let _ = s.inbound.send(Inbound::GroupsOff).await;
}

/// add 행의 대상이 이미 그룹 멤버면(다른 멤버의 add 가 먼저 확정됐다) 행을 지우고 그 변경 줄을 확정으로 돌린다 — `true`.
/// 같은 사람을 다시 넣는 Commit 은 만들 수 없어(이미 잎이 있다) 두면 Boot 물러섬마다 다시 해 같은 그룹 행을 끝없이 막는다
/// (g025 11-04: 둘이 같은 사람을 5초 차로 더함). 확정 신호는 seq 없이 — 코어는 기다림만 지운다(멤버 줄은 상대 add 의 것).
async fn add_already_done(
    s: &Shared,
    m: &Mls,
    item: &outbox::Item,
    gid: &str,
    plain: &Value,
) -> bool {
    let Some(subject) = plain.get("subject").and_then(Value::as_str).map(user_part) else {
        return false;
    };
    let Some(st) = crate::mls_conn::group_state(m, &dir_view(s), gid, server_of(&s.me_address))
    else {
        return false;
    };
    if !st.members.iter().any(|a| user_part(a) == subject) {
        return false;
    }
    let change_id = plain
        .pointer("/body/text")
        .and_then(Value::as_str)
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|a| a.get("orig").and_then(Value::as_str).map(str::to_owned))
        .or_else(|| item.msg_id.clone());
    tracing::info!(gid, "더하려는 사람이 이미 멤버 — add 행을 끝냄");
    let _ = s.store.remove(item.seq);
    if let Ok(mut k) = s.row_kps.lock() {
        k.remove(&item.seq);
    }
    if let Ok(mut w) = s.row_wait.lock() {
        w.remove(&item.seq);
    }
    if let Some(change_id) = change_id {
        let _ = s
            .inbound
            .send(Inbound::GroupChangePending {
                change_id,
                pending: crate::ChangePending::Final,
                seq: None,
            })
            .await;
    }
    true
}

/// KeyPackage 가져오기 상한이 이만큼보다 오래 남았으면 기다리지 않고 그 변경을 실패로(g025 11-04 판정).
const CLAIM_LIMIT_WAIT_MAX: Duration = Duration::from_secs(600);

/// 가져오기 상한으로 끝내는 행: 코어에 `Nack rate_limited` — 다시 낸 변경 행(무효 뒤)이면 처음 줄 키(`orig`)로(코어가 그
/// 변경의 실패 줄·다시 하기를 그린다). 1:1 처음 열기면 그 글의 보내기 실패.
async fn fail_rate_limited(s: &Shared, item: &outbox::Item, until: Option<String>) {
    let orig = head_plain(s, item.seq).and_then(|(p, _)| {
        p.pointer("/body/text")
            .and_then(Value::as_str)
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
            .and_then(|a| a.get("orig").and_then(Value::as_str).map(str::to_owned))
    });
    if let Ok(mut k) = s.row_kps.lock() {
        k.remove(&item.seq);
    }
    let _ = s.store.remove(item.seq);
    let _ = s
        .inbound
        .send(Inbound::Nack {
            msg_id: orig.or_else(|| item.msg_id.clone()).unwrap_or_default(),
            reason: "rate_limited".into(),
            until,
        })
        .await;
}

/// 큐 맨 앞 행을 실패로 빼고 코어에 nack 으로 알린다.
async fn fail_row(s: &Shared, item: &outbox::Item, reason: &str) {
    let msg_id = item.msg_id.clone().unwrap_or_default();
    let _ = s.store.remove(item.seq);
    let _ = s
        .inbound
        .send(Inbound::Nack {
            msg_id,
            reason: reason.into(),
            until: None,
        })
        .await;
}

/// 사람 주소의 서버.
fn server_of(a: &str) -> &str {
    a.split_once('@').map_or("", |(_, x)| x)
}

/// 사람 주소의 아이디.
fn user_part(a: &str) -> String {
    a.split('@').next().unwrap_or_default().to_owned()
}

/// group 대화의 큐 맨 앞(묶음 22 h1): 응용 메시지는 그 그룹으로 봉인, 만들기·add 는 KeyPackage 를 가져와 Commit 으로. 같은 그룹의
/// 내 Commit 이 확정을 기다리면 다음 Commit 은 기다린다(relay 가 pending 중엔 stale_epoch, §12-21).
async fn group_head(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    item: &outbox::Item,
    plain: &Value,
) -> Result<bool, ()> {
    let Some(gid) = crate::group_io::group_context(plain) else {
        fail_row(s, item, "unroutable").await;
        return Ok(false);
    };
    let op = (plain.get("kind").and_then(Value::as_str) == Some("group"))
        .then(|| plain.get("group_op").and_then(Value::as_str))
        .flatten()
        .map(str::to_owned);
    let group = crate::mls_conn::load(m, gid.as_bytes());
    match op.as_deref() {
        None => {
            // #1733 내 external commit(다시 들기)이 확정을 기다린다 — 로컬은 보낼 때 이미 merge 해 그룹이 있지만, relay 는 확정
            // 전엔 이 기기를 잎으로 보지 않아 지금 보낸 글을 `unroutable` 로 거절한다(못 든 동안 쥐고 있던 글이 든 직후 실패로
            // 끝났다). 결과(commit_final·commit_void·거절)가 올 때까지 쥔다. 결과를 놓쳤을 때 영영 쥐지 않게 상한을 둔다.
            // 보통은 [`pick_row`] 가 이 행을 기다림으로 세어 여기 오지 않는다 — 안전망.
            if rejoin_unsettled(s, &gid) {
                return Ok(false);
            }
            let Some(mut g) = group else {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            };
            match crate::mls_conn::seal_app(m, &s.config.keys, &mut g, plain) {
                Ok(frame) => {
                    count_sent(s, m, gid.as_bytes());
                    Ok(s.store.reseal(item.seq, &frame).is_ok())
                }
                Err(crate::mls::Error::Rejected("frame_too_large")) => {
                    fail_row(s, item, "too_large").await;
                    Ok(false)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "MLS 그룹 봉인 실패 — 잠시 뒤 다시");
                    *boot = Some(Boot::Backoff {
                        seq: item.seq,
                        until: Instant::now() + BOOT_BACKOFF,
                        tries: 0,
                        limited: None,
                    });
                    Ok(false)
                }
            }
        }
        Some(op @ ("create" | "add")) => {
            if group.as_ref().is_some_and(|g| g.pending_commit().is_some()) {
                pending_hold(s, ws, m, item.seq, &gid).await?;
                return Ok(false);
            }
            if op == "add" && group.is_none() {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            }
            if op == "add" && add_already_done(s, m, item, &gid, plain).await {
                if boot.as_ref().is_some_and(|b| b.seq() == item.seq) {
                    *boot = None;
                }
                return Ok(false);
            }
            // 그룹을 끈 relay(22 §12-30) — 시작 프레임을 보내지 않고 만들기 실패.
            if op == "create" && group.is_none() && s.groups.lock().is_ok_and(|g| *g == Some(false))
            {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            }
            match boot {
                Some(Boot::Backoff { until, .. }) if Instant::now() < *until => return Ok(false),
                Some(Boot::GClaiming { since, .. }) if since.elapsed() < CLAIM_WAIT => {
                    return Ok(false)
                }
                Some(Boot::GStarting { .. }) => return Ok(false),
                _ => {}
            }
            let empty_create = op == "create"
                && plain
                    .get("subjects")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty);
            // §7-40 ③: 보낸 start 의 답을 못 받고 끊겼다(relay 멈춤 등) — 로컬엔 나 혼자 epoch 0 그룹이 남고, relay 는 그 start 를
            // 받았는지 모른다. 그 그룹을 지우고 start 를 다시 보낸다: relay 가 이미 받았으면 같은 기기 다시 start(#805)로 갈아
            // 끼우고 ack, 아니면 처음 받음 — 어느 쪽이든 Final 로 모인다. 두면 아래 claim 길에서 '넣을 기기 없음'으로 늘 실패했다.
            let group = if empty_create
                && group
                    .as_ref()
                    .is_some_and(|g| g.epoch().as_u64() == 0 && g.members().count() == 1)
            {
                tracing::info!("답 모르는 그룹 start — 로컬 혼자 그룹을 지우고 다시 start");
                crate::mls_conn::drop_group(m, gid.as_bytes());
                None
            } else {
                group
            };
            if group.is_some() && reseal_with_kps(s, m, item.seq) {
                return Ok(true);
            }
            // §7-29: 넣을 사람 0명(초대만 섞어 만듦)이면 KeyPackage 없이 start 만 — 혼자인 그룹이 relay 의 정상 첫 상태이고, 내 다른
            // 기기는 그 뒤 새 기기 Add 로 든다(빈 create Commit 은 relay 가 받지 않는다).
            if empty_create && group.is_none() {
                return if group_start_row(s, ws, m, boot, item.seq, plain, gid, Vec::new()).await {
                    Ok(true)
                } else {
                    Err(())
                };
            }
            let dir = dir_view(s);
            let my_device = s.config.keys.device_id().as_str().to_owned();
            let mut users: Vec<String> = if op == "create" {
                plain
                    .get("subjects")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(user_part)
                    .collect()
            } else {
                plain
                    .get("subject")
                    .and_then(Value::as_str)
                    .map(user_part)
                    .into_iter()
                    .collect()
            };
            if op == "create" {
                users.push(s.config.user.clone());
            }
            let targets = crate::mls_conn::claim_users(&dir, &users, &my_device);
            if targets.is_empty() {
                tracing::warn!(op, "그룹에 넣을 기기가 없다 — 실패 처리");
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            }
            if !send_text(
                ws,
                json!({"t": "key_packages.claim", "device_ids": targets}).to_string(),
            )
            .await
            {
                return Err(());
            }
            let tries = match boot {
                Some(Boot::Backoff { tries, .. }) => *tries,
                _ => 0,
            };
            *boot = Some(Boot::GClaiming {
                seq: item.seq,
                since: Instant::now(),
                tries,
            });
            Ok(false)
        }
        Some(op)
            if matches!(op, "remove" | "admin" | "org_left")
                || (op == "leave"
                    && plain
                        .get("subject")
                        .and_then(Value::as_str)
                        .is_some_and(|x| x != s.me_address)) =>
        {
            let Some(g) = group else {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            };
            if g.pending_commit().is_some() {
                pending_hold(s, ws, m, item.seq, &gid).await?;
                return Ok(false);
            }
            if matches!(boot, Some(Boot::Backoff { until, .. }) if Instant::now() < *until) {
                return Ok(false);
            }
            let Some(subject) = plain.get("subject").and_then(Value::as_str).map(user_part) else {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            };
            if requeued_change_check(s, m, item, &gid, op, plain).await {
                return Ok(false);
            }
            let change = if op == "admin" {
                // 16 의 admin 은 그 사람의 관리자 표시를 뒤집는다.
                let a = format!("{subject}@{}", server_of(&s.me_address));
                let dir = dir_view(s);
                let users = { dir.users() };
                let mut admins = crate::mls::effective_admins(&g, server_of(&s.me_address), |d| {
                    use crate::mls_rules::Directory as _;
                    users
                        .iter()
                        .find(|u| dir.devices(u).iter().any(|x| x.device_id == d))
                        .cloned()
                        .or_else(|| dir.former_user(d))
                });
                if let Some(i) = admins.iter().position(|x| *x == a) {
                    admins.remove(i);
                } else {
                    admins.push(a);
                }
                crate::mls_conn::Change::Admins(admins)
            } else {
                crate::mls_conn::Change::Remove(crate::mls_conn::leaves_of(
                    &dir_view(s),
                    &s.store,
                    &g,
                    &subject,
                ))
            };
            if seal_group_change(s, m, item.seq, &change) {
                Ok(true)
            } else {
                tracing::warn!(op, "그룹 Commit 을 만들 수 없음 — 실패 처리");
                fail_row(s, item, "unroutable").await;
                Ok(false)
            }
        }
        // 사람 op 가 아닌 Commit(§12-15): 새 기기 Add·폐기 기기 Remove·주기 Update. 이미 된 일이면 조용히 뺀다.
        Some("update") => {
            let rejoin = plain
                .pointer("/body/text")
                .and_then(Value::as_str)
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
                .is_some_and(|a| a.get("task").and_then(Value::as_str) == Some("rejoin"));
            if rejoin {
                if matches!(boot, Some(Boot::Backoff { until, .. }) if Instant::now() < *until) {
                    return Ok(false);
                }
                return rejoin_step(s, ws, m, boot, item.seq, &gid, false).await;
            }
            let Some(g) = group else {
                let _ = s.store.remove(item.seq);
                return Ok(false);
            };
            if g.pending_commit().is_some() {
                pending_hold(s, ws, m, item.seq, &gid).await?;
                return Ok(false);
            }
            let tries = match boot {
                Some(Boot::Backoff { until, .. }) if Instant::now() < *until => return Ok(false),
                Some(Boot::GClaiming { since, .. }) if since.elapsed() < CLAIM_WAIT => {
                    return Ok(false)
                }
                Some(Boot::Backoff { tries, .. }) => *tries,
                _ => 0,
            };
            let asked: Value = plain
                .pointer("/body/text")
                .and_then(Value::as_str)
                .and_then(|t| serde_json::from_str(t).ok())
                .unwrap_or_default();
            let device = asked.get("device").and_then(Value::as_str);
            let change = match asked.get("task").and_then(Value::as_str) {
                Some("add_device") => {
                    let Some(d) = device.filter(|d| crate::mls_conn::leaf_of(&g, d).is_none())
                    else {
                        let _ = s.store.remove(item.seq);
                        return Ok(false);
                    };
                    if reseal_with_kps(s, m, item.seq) {
                        return Ok(true);
                    }
                    if tries > TASK_TRIES {
                        tracing::warn!("새 기기 KeyPackage 가 없다 — 그만둠");
                        let _ = s.store.remove(item.seq);
                        *boot = None;
                        return Ok(false);
                    }
                    if !send_text(
                        ws,
                        json!({"t": "key_packages.claim", "device_ids": [d]}).to_string(),
                    )
                    .await
                    {
                        return Err(());
                    }
                    *boot = Some(Boot::GClaiming {
                        seq: item.seq,
                        since: Instant::now(),
                        tries,
                    });
                    return Ok(false);
                }
                Some("remove_device") => {
                    match device.and_then(|d| crate::mls_conn::leaf_of(&g, d).map(|i| (d, i))) {
                        Some((d, i)) => {
                            // #1517: pair·self 의 [`task_head`] 와 같은 확인(받는 쪽 ctx 의 members 와 같은 식).
                            let members = crate::mls_conn::group_conv(&dir_view(s), &gid).members;
                            if !duty_remove_ok(s, ws, boot, item.seq, &gid, &members, d).await? {
                                return Ok(false);
                            }
                            crate::mls_conn::Change::Remove(vec![i])
                        }
                        None => {
                            let _ = s.store.remove(item.seq);
                            return Ok(false);
                        }
                    }
                }
                Some("self_update") => crate::mls_conn::Change::Update,
                _ => {
                    let _ = s.store.remove(item.seq);
                    return Ok(false);
                }
            };
            let self_update = matches!(change, crate::mls_conn::Change::Update);
            if seal_group_change(s, m, item.seq, &change) {
                if self_update {
                    let hash = s
                        .store
                        .peek()
                        .ok()
                        .flatten()
                        .and_then(|i| crate::mls_conn::frame_commit_hash(&i.frame));
                    if let (Some(h), Ok(mut u)) = (hash, s.self_updates.lock()) {
                        u.insert(h);
                    }
                }
                Ok(true)
            } else {
                tracing::warn!("update Commit 을 만들 수 없음 — 그만둠");
                let _ = s.store.remove(item.seq);
                Ok(false)
            }
        }
        Some("rename") => {
            let Some(mut g) = group else {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            };
            match crate::mls_conn::seal_app(m, &s.config.keys, &mut g, plain) {
                Ok(frame) => Ok(s.store.reseal(item.seq, &frame).is_ok()),
                Err(e) => {
                    tracing::warn!(error = %e, "이름 바꾸기 봉인 실패 — 실패 처리");
                    fail_row(s, item, "internal").await;
                    Ok(false)
                }
            }
        }
        Some("leave") => {
            // 나가는 사람은 자기 잎을 자기 Commit 으로 못 뺀다 — wire app 으로 알리면 relay 가 표에서 빼고 남은 기기에
            // remove_user duty 를 준다(§12-13 ②).
            let Some(mut g) = group else {
                fail_row(s, item, "unroutable").await;
                return Ok(false);
            };
            let mut msg = plain.clone();
            msg["subject"] = Value::String(s.me_address.clone());
            match crate::mls_conn::seal_app(m, &s.config.keys, &mut g, &msg) {
                Ok(frame) => Ok(s.store.reseal(item.seq, &frame).is_ok()),
                Err(e) => {
                    tracing::warn!(error = %e, "나가기 봉인 실패 — 실패 처리");
                    fail_row(s, item, "internal").await;
                    Ok(false)
                }
            }
        }
        Some(other) => {
            tracing::warn!(op = other, "아직 MLS 로 못 하는 그룹 변경 — 실패 처리");
            fail_row(s, item, "internal").await;
            Ok(false)
        }
    }
}

/// group 변경 행을 KeyPackage 로 Commit 으로 봉인해 행에 둔다(다음 틱에 flush_one 이 보냄). 헤더를 확정 때 쓰려고 남긴다.
/// group 만들기 행의 start(epoch 0, 나 혼자)를 보내고 `GStarting` 으로 둔다 — ack 뒤 `kps` 로 처음 멤버 create Commit, `kps`
/// 가 비면(넣을 사람 0명, §7-29) start ack 가 곧 완료. 만들 수 없으면 물러섰다 다시. 연결에 못 쓰면 `false`.
#[allow(clippy::too_many_arguments)]
async fn group_start_row(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    plain: &Value,
    gid: String,
    kps: Vec<openmls::prelude::KeyPackage>,
) -> bool {
    let backoff = || {
        Some(Boot::Backoff {
            seq,
            until: Instant::now() + BOOT_BACKOFF,
            tries: 0,
            limited: None,
        })
    };
    let Some(msg_id) = new_msg_id(s) else {
        *boot = backoff();
        return true;
    };
    let to = plain
        .pointer("/to/address")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let Some(f) = crate::mls_conn::group_start(m, &boot_head(s, &to, &msg_id), &gid) else {
        *boot = backoff();
        return true;
    };
    // 처음 이름은 이 기기에 두고, 멤버에게는 create 확정 뒤 rename 으로(§12-23).
    if let Some(name) = plain
        .pointer("/body/text")
        .and_then(Value::as_str)
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|b| b.get("name").and_then(Value::as_str).map(str::to_owned))
    {
        let _ = openmls_traits::OpenMlsProvider::storage(&m.provider).set_group_meta(
            gid.as_bytes(),
            Some(&name),
            None,
            None,
        );
    }
    if !send_text(ws, f).await {
        return false;
    }
    *boot = Some(Boot::GStarting {
        seq,
        msg_id,
        gid,
        kps,
    });
    true
}

/// 넣을 사람 0명으로 만든 그룹(§7-29 — 초대만 섞어 만듦)의 start 가 받아들여졌다: create Commit 없이(relay 는 빈 create Commit 을
/// 받지 않는다) 그 행을 끝낸다 — 기다림 줄은 확정(seq 없음), 행은 ack.
async fn finish_solo_create(s: &Shared, seq: i64) -> Result<(), End> {
    let Ok(Some(item)) = s.store.get(seq) else {
        return Ok(());
    };
    let msg_id = item.msg_id.clone().unwrap_or_default();
    if let Err(e) = s.store.remove(seq) {
        tracing::warn!(error = %e, "큐 삭제 실패");
    }
    if let Ok(mut k) = s.row_kps.lock() {
        k.remove(&seq);
    }
    emit(
        s,
        Inbound::GroupChangePending {
            change_id: msg_id.clone(),
            pending: crate::ChangePending::Final,
            seq: None,
        },
    )
    .await?;
    emit(s, Inbound::Ack { msg_id }).await
}

fn seal_group_commit(s: &Shared, m: &Mls, seq: i64, kps: &[openmls::prelude::KeyPackage]) -> bool {
    if let Ok(mut k) = s.row_kps.lock() {
        k.insert(seq, kps.to_vec());
    }
    seal_group_change(s, m, seq, &crate::mls_conn::Change::Add(kps))
}

/// 이 행이 앞서 가져온 KeyPackage 로 다시 봉인했으면 `true`(그룹이 이미 있을 때만 — 만들기의 start 는 다시 하지 않는다).
fn reseal_with_kps(s: &Shared, m: &Mls, seq: i64) -> bool {
    let kps = s.row_kps.lock().ok().and_then(|k| k.get(&seq).cloned());
    kps.is_some_and(|kps| seal_group_change(s, m, seq, &crate::mls_conn::Change::Add(&kps)))
}

/// group 변경 행을 그 [`crate::mls_conn::Change`] 의 Commit 으로 봉인해 행에 둔다(다음 틱에 flush_one 이 보냄). 헤더를 확정 때 쓰려고 남긴다.
fn seal_group_change(s: &Shared, m: &Mls, seq: i64, change: &crate::mls_conn::Change<'_>) -> bool {
    let Some((plain, _)) = head_plain(s, seq) else {
        return false;
    };
    let Some(gid) = crate::group_io::group_context(&plain) else {
        return false;
    };
    let Some(mut g) = crate::mls_conn::load(m, gid.as_bytes()) else {
        return false;
    };
    let op = plain
        .get("group_op")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut msg = plain.clone();
    if op == "create" {
        // §12-22: start 뒤 첫 Commit — subjects, base_seq 1.
        msg["base_seq"] = json!(1);
    }
    let epoch = g.epoch().as_u64();
    let Some(frame) = crate::mls_conn::group_commit(m, &s.config.keys, &mut g, &msg, change) else {
        tracing::warn!(op, "그룹 Commit 만들기 실패");
        return false;
    };
    // #2230 만든 때를 적는다(임자 없는 pending 을 걷는 상한의 시작) — 만들 때·걷을 때 로그로 다음에 가릴 수 있게.
    crate::mls_conn::pending_made(m, gid.as_bytes(), epoch, s.clock.now().0);
    tracing::info!(gid, epoch, seq, op, "그룹 Commit(pending) 만듦");
    if matches!(op.as_str(), "create" | "add" | "remove" | "admin") {
        let asked = plain
            .pointer("/body/text")
            .and_then(Value::as_str)
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
            .unwrap_or(Value::Null);
        let tries = asked
            .get("tries")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let orig = asked
            .get("orig")
            .and_then(Value::as_str)
            .or_else(|| plain.get("msg_id").and_then(Value::as_str))
            .unwrap_or_default()
            .to_owned();
        if let Ok(mut t) = s.commit_tries.lock() {
            t.insert((gid.clone(), epoch), (tries, orig));
        }
        // §7-47: 코어가 add 를 누를 때 정한 history(이 add 전 글이 있었나) — 확정 뒤 이름 다시 보내기에 얹는다. 무효 뒤 다시 낸
        // 행(requeue)은 history 가 없어 처음 값이 그대로 남는다.
        if let (true, Some(x), Some(h)) = (
            op == "add",
            plain.get("subject").and_then(Value::as_str),
            asked.get("history").and_then(Value::as_bool),
        ) {
            let _ = m
                .provider
                .storage()
                .put_flag_value(&crate::mls_conn::add_history_key(&gid, x), i64::from(h));
        }
    }
    if let Some(hash) = crate::mls_conn::frame_commit_hash(&frame) {
        // create 는 처음 멤버(subjects)를 줄바꿈으로 이어 남긴다 — 무효면 같은 create 를 다시 낸다.
        let subjects = plain.get("subjects").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        });
        let subject = plain
            .get("subject")
            .and_then(Value::as_str)
            .or(subjects.as_deref());
        let _ = crate::mls_conn::put_commit_meta(
            m,
            gid.as_bytes(),
            epoch,
            &hash,
            &op,
            &s.me_address,
            subject,
        );
    }
    // 사람 op 면 변경 줄 키를 이 epoch 에 남기고 화면에 '기다림'(§12-27 ⓒ). 키는 처음 보낸 msg_id — 다시 봉인한 행(orig)도 같다.
    // 이 함수는 동기라 try_send — 채널이 차서 빠져도 코어는 처음 보낼 때 이미 기다림으로 그렸다.
    if op != "update" {
        let change_id = plain
            .pointer("/body/text")
            .and_then(Value::as_str)
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
            .and_then(|a| a.get("orig").and_then(Value::as_str).map(str::to_owned))
            .or_else(|| {
                plain
                    .get("msg_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if let Some(change_id) = change_id {
            let _ = m
                .provider
                .storage()
                .put_change(gid.as_bytes(), epoch, &change_id);
            if let (true, Some(x)) = (
                matches!(op.as_str(), "remove" | "admin"),
                plain.get("subject").and_then(Value::as_str),
            ) {
                if let Ok(mut l) = s.latest_change.lock() {
                    l.insert((gid.clone(), op.clone(), x.to_owned()), change_id.clone());
                }
            }
            let _ = s.inbound.try_send(Inbound::GroupChangePending {
                change_id,
                pending: crate::ChangePending::Waiting,
                seq: None,
            });
        }
    }
    seal_or_blob(s, seq, &frame)
}

/// 큰 Handshake 올리기 실패(§5c): 쥔 Commit 을 버리고(external commit 이면 그룹 상태도) 행을 빈 send 로 — 다음 틱에 다시
/// 봉인한다. 같은 행이 세 번 실패하면 그 행을 실패로.
async fn blob_up_failed(
    s: &Shared,
    m: &Mls,
    seq: i64,
    fails: &mut std::collections::HashMap<i64, u32>,
) -> Result<(), End> {
    let n = fails.entry(seq).or_insert(0);
    *n += 1;
    let plain = head_plain(s, seq).map(|(p, _)| p);
    if let Some(gid) = plain.as_ref().and_then(crate::group_io::group_context) {
        if rejoin_row_gid(s, seq).is_some() {
            if let Ok(mut r) = s.rejoining.lock() {
                r.remove(&gid);
            }
            crate::mls_conn::drop_group(m, gid.as_bytes());
        } else {
            crate::mls_conn::clear_pending(m, gid.as_bytes());
        }
    }
    if *n < 3 {
        tracing::info!(seq, "Handshake blob 올리기 실패 — 다시 봉인");
        let _ = s.store.promote_mls_blob(seq, "");
        return Ok(());
    }
    fails.remove(&seq);
    tracing::warn!(seq, "Handshake blob 올리기 세 번 실패 — 그 행을 실패로");
    let _ = s.store.remove(seq);
    let msg_id = plain
        .as_ref()
        .and_then(|p| p.get("msg_id").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    emit(
        s,
        Inbound::Nack {
            msg_id,
            reason: "internal".into(),
            until: None,
        },
    )
    .await
}

/// blob 칸을 받지 못했다(§5c — 없음·해시 어긋남): 받았다고 하고 버린다. group Commit 이면 처리하지 못한 것이니 commit_fail.
async fn blob_get_failed(
    ws: &mut Ws,
    ack_tx: &mpsc::UnboundedSender<String>,
    message: &Value,
) -> Result<(), End> {
    if message.pointer("/body/wire").and_then(Value::as_str) == Some("commit") {
        if let (Some(gid), Some(epoch), Some(hash)) = (
            crate::group_io::group_context(message),
            message.get("epoch").and_then(Value::as_u64),
            message
                .pointer("/body/payload/blob/sha256")
                .and_then(Value::as_str),
        ) {
            let f = json!({"t": "commit_fail", "group": gid, "epoch": epoch, "commit_hash": hash});
            if !send_text(ws, f.to_string()).await {
                return Err(End::AfterReady);
            }
        }
    }
    if let Some(id) = message.get("msg_id").and_then(Value::as_str) {
        let _ = ack_tx.send(id.to_owned());
    }
    Ok(())
}

/// 봉인한 group Handshake 프레임을 행에 둔다 — 메시지가 상한을 넘으면 blob 으로 올릴 행(`mls_blob`)으로(§5c).
fn seal_or_blob(s: &Shared, seq: i64, frame: &str) -> bool {
    match crate::mls_blob::unsigned_if_oversize(frame, s.config.mls_inline_max) {
        Some(m) => {
            tracing::info!(
                seq,
                size = m.len(),
                "큰 Handshake — blob 으로 올린 뒤 보낸다"
            );
            s.store.demote_to_mls_blob(seq, &m).unwrap_or(false)
        }
        None => s.store.reseal(seq, frame).is_ok(),
    }
}

/// 그 행이 group `create` 의 Commit(start 는 끝나 그룹이 있음)이면 gid.
fn create_row_gid(s: &Shared, seq: i64) -> Option<String> {
    let plain: Value =
        serde_json::from_str(&s.store.plain_of(seq).ok().flatten().flatten()?).ok()?;
    if plain.get("kind").and_then(Value::as_str) != Some("group")
        || plain.get("group_op").and_then(Value::as_str) != Some("create")
    {
        return None;
    }
    let gid = crate::group_io::group_context(&plain)?;
    let m = s.mls.as_deref()?;
    crate::mls_conn::load(m, gid.as_bytes()).map(|_| gid)
}

/// 거절된 행이 group Commit(app 으로 가는 rename·내 leave 말고)이면 그 그룹의 pending Commit 과 확정용 헤더를 버린다.
fn clear_own_commit(s: &Shared, m: &Mls, seq: i64) {
    let Some(plain) = s
        .store
        .plain_of(seq)
        .ok()
        .flatten()
        .flatten()
        .and_then(|p| serde_json::from_str::<Value>(&p).ok())
    else {
        return;
    };
    if plain.get("kind").and_then(Value::as_str) != Some("group") {
        return;
    }
    let op = plain
        .get("group_op")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // 내 leave(app)는 subject 없이 큐에 들어온다(봉인 때 붙임) — 없음 또는 나.
    let mine = plain
        .get("subject")
        .and_then(Value::as_str)
        .is_none_or(|x| x == s.me_address);
    if op == "rename" || (op == "leave" && mine) {
        return;
    }
    if let Some(gid) = crate::group_io::group_context(&plain) {
        if crate::mls_conn::load(m, gid.as_bytes()).is_some_and(|g| g.pending_commit().is_some()) {
            crate::mls_conn::clear_pending(m, gid.as_bytes());
        }
    }
}

/// duty 줄 한 칸(§7 — rank k 는 k × 2분 뒤, rank 15 이상은 30분).
const DUTY_STEP: Duration = Duration::from_secs(120);
/// 기기 단위 일 행이 빈 KeyPackage 답으로 물러서는 최대 횟수(2·4…64초) — 넘으면 그만둔다(relay 가 다음 접속 때 다시 준다).
const TASK_TRIES: u32 = 6;
/// 가져온 KeyPackage 로 무엇을 할지(#605).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KpWait {
    /// 넣을 사람 모두의 몫이 있다 — 봉인.
    Go,
    /// 아직 없다 — 물러섰다 다시 가져온다.
    Again,
    /// 기다려도 안 된다(기기 없는 사람·상한) — 실패로 보인다.
    Fail,
}

/// `all` = 넣을 사람 모두의 KeyPackage 가 왔다, `no_device` = 디렉터리 기기가 없는 사람이 있다, `tries` = 앞서 물러선 횟수.
fn kp_wait(all: bool, no_device: bool, tries: u32) -> KpWait {
    if all {
        KpWait::Go
    } else if (no_device && tries >= NO_DEVICE_TRIES) || tries + 1 >= GROUP_KP_TRIES {
        KpWait::Fail
    } else {
        KpWait::Again
    }
}

/// 그룹 만들기·add 가 넣을 사람 모두의 KeyPackage 를 기다리는 횟수(#605 — 물러섬 2·4·8·16·32·60·60초, 약 3분). 넘으면
/// 실패로 보인다(조용히 '만드는 중'에 남지 않게).
const GROUP_KP_TRIES: u32 = 8;
/// 디렉터리에 기기가 없는 사람이 있어도 처음 이만큼은 기다린다(#605 리뷰 🟡 — 디렉터리가 늦게 오는 것과 갈라, 약 6초).
const NO_DEVICE_TRIES: u32 = 2;
/// pair·self 의 기기 단위 일 행의 `kind`(이 크레이트 안에서만 — 보내지 않는다).
const TASK_KIND: &str = "mls_task";

/// relay 의 `duty`(§7·§12-13 ②). rank 0 은 바로, k 는 k × 2분 뒤에도 아직 할 일이면.
fn take_duty(s: &Shared, m: &Mls, frame: &Value) {
    let rank = frame.get("rank").and_then(Value::as_u64).unwrap_or(0);
    if rank == 0 {
        run_duty(s, m, frame);
        return;
    }
    let key = |f: &Value| {
        ["group", "task", "subject"].map(|k| f.get(k).and_then(Value::as_str).map(str::to_owned))
    };
    if let Ok(mut w) = s.duty_wait.lock() {
        if !w.iter().any(|(_, f)| key(f) == key(frame)) {
            let wait = DUTY_STEP * u32::try_from(rank.min(15)).unwrap_or(15);
            w.push((Instant::now() + wait, frame.clone()));
        }
    }
}

/// 때가 된 rank k>0 duty 를 한다.
fn due_duties(s: &Shared, m: &Mls) {
    let now = Instant::now();
    let due: Vec<Value> = match s.duty_wait.lock() {
        Ok(mut w) => {
            let (due, keep): (Vec<_>, Vec<_>) = w.drain(..).partition(|(at, _)| *at <= now);
            *w = keep;
            due.into_iter().map(|(_, f)| f).collect()
        }
        Err(_) => return,
    };
    for f in &due {
        run_duty(s, m, f);
    }
}

/// '다시 받기'로 부탁받은 그룹마다(§9): 멈춤·다시 볼 행을 걷고 `syncing` 으로 막아 둔 채(다시 들어가기 전 epoch 로 보내지 않게)
/// external commit 으로 다시 들어간다. 들어가면 [`on_rejoined`] 가 `ok` 로.
async fn rejoin_asked(s: &Shared, m: &Mls) -> Result<(), End> {
    let asks: Vec<String> = s
        .rejoin_asks
        .lock()
        .map(|mut a| std::mem::take(&mut *a))
        .unwrap_or_default();
    for header in asks {
        let Some(gid) = crate::mls_conn::gid_of_header(&header) else {
            continue;
        };
        let st = m.provider.storage();
        let _ = st.drop_stalled(&gid);
        let _ = st.clear_state(&gid);
        let _ = st.set_state(
            &gid,
            crate::mls_store::GroupState::Syncing,
            crate::mls_conn::REJOIN_ASKED,
            s.clock.now().0,
        );
        if let Ok(Some(conversation)) = st.conv(&gid) {
            emit(
                s,
                Inbound::ConversationSync {
                    conversation,
                    state: Some(crate::mls_store::GroupState::Syncing),
                    lost_since: st.lost(&gid).ok().flatten(),
                },
            )
            .await?;
        }
        enqueue_rejoin(s, m, &header);
    }
    Ok(())
}

/// 다시 들어갔다(external commit 이 받아들여짐) — 막혀 있었으면 풀고 코어에 `ok`(멈춘 동안 버린 글의 때와 함께) 뒤 다시 접속해
/// 막힌 동안 ack 하지 않은 Handshake 를 relay 에서 다시 받는다(`Err(AfterReady)`).
/// 든 뒤(Welcome·external) 트리에 남은 폐기 잎을 duty 를 기다리지 않고 스스로 뺀다(#577 설계 결정 — 들 때 그 잎을 통과로
/// 봤으니 내가 빼기 경쟁에 낀다). group 만. 이미 빠졌거나 다른 멤버가 먼저 빼면 행이 저절로 빠진다(run_duty·Commit 만들 때 잎 없음).
fn remove_revoked_leaves(s: &Shared, m: &Mls, gid: &str) {
    remove_revoked_leaves_since(s, m, gid, None);
}

/// 받은 group Commit 이 확정돼 merge 된 뒤, 그 Commit 으로 **새로 생긴** 잎 중 폐기된 기기를 스스로 뺀다(0.3.0 관문 B18 보안
/// 리뷰). 넣은 뒤 폐기된 기기의 Add 를 받아들이므로([`crate::mls_rules`] `revoked_same_key`), 확정 전 창 안에 폐기된 잎은
/// relay 가 remove_device 일감을 만들지 않아(폐기 때 그 잎이 아직 없었다) 일감 없이 남을 수 있다 — 받아들인 멤버가 뺀다.
/// 전부터 있던 폐기 잎은 relay 일감의 몫이라 건드리지 않는다(Commit 마다 모든 멤버가 빼기 경쟁을 하지 않게).
fn remove_new_revoked_leaves(s: &Shared, m: &Mls, gid: &str, before: &[String]) {
    remove_revoked_leaves_since(s, m, gid, Some(before));
}

fn remove_revoked_leaves_since(s: &Shared, m: &Mls, gid: &str, before: Option<&[String]>) {
    let Some(g) = crate::mls_conn::load(m, gid.as_bytes()) else {
        return;
    };
    let dir = dir_view(s);
    let members = crate::mls_conn::group_conv(&dir, gid).members;
    let ctx = crate::mls_rules::RuleCtx {
        views: Default::default(),
        dir: &dir,
        members: &members,
        expect_sender: None,
        keep_as: None,
        push_opened: false,
        group: None,
    };
    let revoked: Vec<String> = crate::mls_conn::leaf_devices(&g)
        .into_iter()
        .map(|(_, d)| d)
        .filter(|d| before.is_none_or(|b| !b.contains(d)))
        .filter(|d| ctx.is_revoked_leaf(d))
        .collect();
    for dev in revoked {
        tracing::info!(gid, dev, "트리에 폐기 잎 — 스스로 뺀다");
        run_duty(
            s,
            m,
            &json!({"group": gid, "task": "remove_device", "subject": dev}),
        );
    }
}

async fn on_rejoined(s: &Shared, m: &Mls, gid: &[u8]) -> Result<(), End> {
    // 다시 들었다 — 뒤처져 못 열어 쥐고 있던 글을 이제 보고한다(보낸 기기가 새 epoch 로 다시 보내면 열린다).
    if let Ok(mut q) = s.unreadable_queue.lock() {
        q.release(gid);
    }
    let _ = m.provider.storage().clear_broken_voids(gid);
    rejoin_state_clear(s, gid).await?;
    if let Ok(mut r) = s.rejoined.lock() {
        r.insert(gid.to_vec(), s.clock.now().0);
    }
    let st = m.provider.storage();
    if crate::mls_conn::blocked(m, gid).is_none() {
        // rejoin_needed 로 다시 들어간 것(막힘 없음)은 잃은 글 표시만 실어 알린다(§12-27 ⓐ) — 다시 접속할 것은 없다.
        if let (Ok(Some(since)), Ok(Some(conversation))) = (st.take_lost(gid), st.conv(gid)) {
            emit(
                s,
                Inbound::ConversationSync {
                    conversation,
                    state: None,
                    lost_since: Some(since),
                },
            )
            .await?;
        }
        return Ok(());
    }
    let _ = st.clear_state(gid);
    let _ = st.drop_stalled(gid);
    let lost_since = st.take_lost(gid).ok().flatten();
    if let Ok(Some(conversation)) = st.conv(gid) {
        emit(
            s,
            Inbound::ConversationSync {
                conversation,
                state: None,
                lost_since,
            },
        )
        .await?;
    }
    Err(End::AfterReady)
}

/// 멈춘 대화를 스스로 다시 보는 기간(§12-19): 처음 멈춘 뒤 30일 — 그 뒤엔 멈춘 채로 두고 '다시 받기'·'나가기'만.
const STALL_RETRY_MS: i64 = 30 * 86_400_000;

/// 멈춘 대화 스스로 풀기(§12-19): 멈추게 한 Handshake 를 지금 디렉터리로 같은 길(pair·self 는 Handshake, group 은 확정된
/// Commit)로 다시 처리한다. epoch 가 올라가면(들어감) 행을 지우고 코어에 풀림을 알린다 — 기록 줄 없음. 아니면 원래 멈춤(상태·이유·
/// 처음 멈춘 때)을 그대로 되돌린다(디렉터리가 아직 늦어 Retry 여도 열린 채 두지 않는다 — 열리면 뒤처진 epoch 로 보낸다).
/// 하나라도 풀리면 `true` — 호출자가 다시 접속해 멈춘 동안 ack 하지 않은 것을 relay 에서 다시 받는다.
async fn redrive_stalled(s: &Shared, m: &Mls) -> Result<bool, End> {
    let st = m.provider.storage();
    let Ok(rows) = st.stalled() else {
        return Ok(false);
    };
    let now_ms = s.clock.now().0;
    let mut freed = false;
    for row in rows {
        let gid = row.group.as_slice();
        if now_ms.saturating_sub(row.since) > STALL_RETRY_MS {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&row.message) else {
            let _ = st.drop_stalled(gid);
            continue;
        };
        let group = message.get("kind").and_then(Value::as_str) == Some("group");
        // 쥔 채 멈춘 group Commit 은 확정(commit_final 이 seq 를 채움)된 것만 다시 본다 — 무효면 이미 지웠다.
        if group && row.group_seq.is_none() {
            continue;
        }
        let Some(snap) = crate::mls_conn::stall_open(m, gid) else {
            continue;
        };
        let handled = if group {
            group_commit_in(s, m, &message, row.group_seq).await?;
            crate::mls_conn::Handled::Done
        } else {
            crate::mls_conn::handle_handshake(
                m,
                &dir_view(s),
                &s.config.user,
                &message,
                now_secs(s),
            )
        };
        match crate::mls_conn::stall_close(m, gid, snap, &handled) {
            crate::mls_conn::Retried::Still => continue,
            crate::mls_conn::Retried::Rejoin(h) => enqueue_rejoin(s, m, &h),
            crate::mls_conn::Retried::Freed => tracing::info!("멈춘 대화가 풀림"),
        }
        let lost_since = st.take_lost(gid).ok().flatten();
        if let Ok(Some(conversation)) = st.conv(gid) {
            emit(
                s,
                Inbound::ConversationSync {
                    conversation,
                    state: None,
                    lost_since,
                },
            )
            .await?;
        }
        freed = true;
    }
    Ok(freed)
}

/// 한 그룹에 내 응용 메시지가 이만큼 쌓이면 주기 Update 를 간격(`Config::update_check`) 기다리지 않고 다음 틱에 본다(#626 §5 —
/// 옛 판 기기는 relay 가 뺀 반응만큼 보낸 기기의 sender ratchet 을 건너뛰고, 우리 설정의 건너뛰기 상한은 1000).
const UPDATE_BURST: u64 = 500;

/// 내 응용 메시지 하나를 셈에 넣고, [`UPDATE_BURST`] 를 넘었으면 다음 틱에 주기 Update 를 보게 한다.
fn count_sent(s: &Shared, m: &Mls, gid: &[u8]) {
    let n = m
        .provider
        .storage()
        .update_sent(gid, s.clock.now().0)
        .unwrap_or(0);
    if n >= UPDATE_BURST {
        if let Ok(mut at) = s.update_checked.lock() {
            *at = None;
        }
    }
}

/// 주기 Update 의 때(§7): 마지막 내 Update(또는 처음 본) 뒤 7일.
const UPDATE_EVERY_MS: i64 = 7 * 86_400_000;
/// 주기 Update 를 냈는데 확정 소식이 없으면(무효·꺼짐) 이만큼 뒤 다시.
const UPDATE_RETRY_MS: i64 = 3_600_000;

/// 때가 된 그룹마다 내 잎 Update 행을 넣는다(§7 — 7일 또는 내 응용 메시지 `update_every_msgs` 개). group 은 `update` Commit,
/// pair·self 는 기기 단위 일. 확정되면 셈을 다시 하고, 소식이 없으면 한 시간 뒤 다시 낸다. '다른 멤버가 접속해 있을 때 먼저'는
/// 접속 신호가 없어 하지 않는다 — 무효면 그 한 시간 뒤 다시(때 + 24시간 안). 간격이 차서 봤으면 `true`(멈춘 대화도 그때 다시 본다).
fn due_updates(s: &Shared, m: &Mls) -> bool {
    {
        let Ok(mut at) = s.update_checked.lock() else {
            return false;
        };
        if at.is_some_and(|t| t.elapsed() < s.config.update_check) {
            return false;
        }
        *at = Some(Instant::now());
    }
    // 새 기기 스스로 들어가기(§7)도 같은 간격으로 본다(틱마다 디렉터리를 보지 않게).
    due_orphan(s, m);
    // #2230 줄 선 행이 없는 임자 없는 pending 도 묻는다.
    pending_sweep(s, m);
    let now = s.clock.now().0;
    let st = m.provider.storage();
    let Ok(due) = st.update_due(now, UPDATE_EVERY_MS, s.config.update_every_msgs) else {
        return true;
    };
    let me = s.config.keys.device_id().as_str().to_owned();
    for gid in due {
        let Some(g) = crate::mls_conn::load(m, &gid).filter(openmls::prelude::MlsGroup::is_active)
        else {
            let _ = st.update_reset(&gid, None);
            continue;
        };
        let _ = st.update_reset(&gid, Some(now - UPDATE_EVERY_MS + UPDATE_RETRY_MS));
        let header = crate::mls_conn::header_of(&gid);
        if header.as_bytes() == gid.as_slice() {
            enqueue_group_row(
                s,
                m,
                &header,
                "update",
                json!({}),
                json!({"op": "update", "task": "self_update"}),
            );
        } else {
            enqueue_task_row(s, &dir_view(s), &g, &header, "self_update", &me);
        }
    }
    true
}

/// 이 기기가 처음 잎 자격(§2b — devcert 사슬이 뿌리에 닿음)을 얻은 때 — mls_flags.
const LEAF_SINCE: &str = "leaf_since";
/// 새 기기 스스로 들어가기의 self·pair 쪽을 한 번 했다 — mls_flags. group 쪽은 relay `groups` 를 받은 뒤 실행마다 본다.
const ORPHAN_DONE: &str = "orphan_done";

/// [`due_updates`] 의 간격과 디렉터리를 받을 때마다 본다. 새 기기(§7): 잎 자격을 얻고 `orphan_wait`(30분) 뒤에도 들지 못한 내 그룹이
/// 있으면 한 번 external commit 으로 들어간다 — 내 다른 기기가 모두 꺼졌거나 잃어서 duty Add 를 낼 기기가 없을 때. 후보: self,
/// 디렉터리의 사람마다 pair, relay `groups` 의 group. 없는 그룹은 GroupInfo 가 오지 않아 행이 그냥 빠진다.
/// 내 다른 폐기 안 된 기기가 없고 끊긴 내 기기가 있으면(메일 확인 끊기·직접 끊기 뒤 이 기기 혼자, #577 §9 ①) Add 를 낼 기기가 없으니
/// 기다리지 않는다.
fn due_orphan(s: &Shared, m: &Mls) {
    let st = m.provider.storage();
    let dir = dir_view(s);
    let me = s.config.keys.device_id().as_str().to_owned();
    // 잎 자격은 relay 와 같은 판정(§2b 사슬) — 확인 전 기기의 external commit 은 거절된다(§4-5 ⓐ).
    let members = vec![s.config.user.clone()];
    let ctx = crate::mls_rules::RuleCtx {
        views: Default::default(),
        dir: &dir,
        members: &members,
        expect_sender: None,
        keep_as: None,
        push_opened: false,
        group: None,
    };
    let key = m.signer.credential().signature_key;
    if !matches!(
        ctx.leaf_verdict(&me, key.as_slice()),
        crate::mls_rules::Verdict::Ok
    ) {
        return;
    }
    let now = s.clock.now().0;
    // 처음부터 기기가 하나뿐인 사용자는 들 대화가 없다 — 내 기기가 끊긴 적이 있을 때만(끊기 완료 뒤 혼자).
    let alone = crate::mls_rules::Directory::devices(&dir, &s.config.user)
        .iter()
        .all(|d| d.device_id == me)
        && (!crate::mls_rules::Directory::revocations(&dir, &s.config.user).is_empty()
            || s.store
                .peers_of(&s.config.user)
                .is_ok_and(|p| p.iter().any(|p| p.trust == crate::outbox::Trust::Revoked)));
    let wait = if alone {
        0
    } else {
        i64::try_from(s.config.orphan_wait.as_millis()).unwrap_or(i64::MAX)
    };
    let since = match st.flag_at(LEAF_SINCE) {
        Ok(Some(t)) => t,
        Ok(None) => {
            let _ = st.set_flag(LEAF_SINCE, now);
            now
        }
        Err(_) => return,
    };
    if now.saturating_sub(since) < wait {
        return;
    }
    if !st.flag(ORPHAN_DONE).unwrap_or(true) {
        let _ = st.set_flag(ORPHAN_DONE, now);
        let mut users = dir.users();
        users.retain(|u| *u != s.config.user);
        users.insert(0, s.config.user.clone());
        for u in users {
            let c = crate::mls_conn::conv(&s.config.user, &u);
            if crate::mls_conn::load(m, &c.gid).is_none() {
                push_task_row(s, &crate::mls_conn::header_of(&c.gid), &u, "rejoin", &me);
            }
        }
    }
    // group: relay `groups` 를 받은 뒤에만(그 전엔 후보를 모름) — 내 사용자는 멤버인데 이 기기에 없는 group, 이번 실행에 한 번.
    if !s.config.groups {
        return;
    }
    let groups: Vec<String> = s
        .known_groups
        .lock()
        .ok()
        .and_then(|k| k.as_ref().map(|k| k.iter().cloned().collect()))
        .unwrap_or_default();
    for g in groups {
        let fresh = s.orphan_tried.lock().is_ok_and(|mut t| t.insert(g.clone()));
        if fresh && crate::mls_conn::load(m, g.as_bytes()).is_none() {
            enqueue_rejoin(s, m, &g);
        }
    }
}

/// 내 기기 그룹(self) 시작 행을 넣는다(mobile-가입 ③ 덧 2·2-a, 실기 확인 11-09 새 계정 휴대폰 '내 에이전트' 빈 화면). self 그룹은
/// 내 기기 대화 글이 있어야 시작되고, relay duty 는 relay 에 있는 그룹에만 나온다 — 새 계정(맥 + 휴대폰, 나에게 글 없음)엔
/// 아무도 만들지 않아 own_stream 이 봉할 키가 없었다. 이 기기에 self 그룹이 없고 잎 자격 있는 내 다른 기기가 있으며 이 기기가
/// 시작 기기([`self_starter`])면, (연결 × 그 기기 집합)마다 한 번 `self_start` 행. relay 에 이미 있으면 그 행이 group_info 답을
/// 보고 그만둔다([`self_start_with`]).
fn due_self_start(s: &Shared, m: &Mls) {
    let c = crate::mls_conn::conv(&s.config.user, &s.config.user);
    if crate::mls_conn::load(m, &c.gid).is_some() {
        return;
    }
    let me = s.config.keys.device_id().as_str().to_owned();
    let mut others = crate::mls_conn::claim_targets(&dir_view(s), &c, &me);
    if others.is_empty() {
        return;
    }
    others.sort();
    if !self_starter(s, &me, &others) {
        return;
    }
    {
        let Ok(mut t) = s.self_start_tried.lock() else {
            return;
        };
        if t.as_ref() == Some(&others) {
            return;
        }
        *t = Some(others);
    }
    push_task_row(
        s,
        &crate::mls_conn::header_of(&c.gid),
        &s.config.user,
        "self_start",
        &me,
    );
}

/// self 그룹을 시작할 기기인가: no_duty 아닌 기기면 그렇다. no_duty(휴대폰)면 내 다른 기기가 모두 휴대폰(디렉터리 os
/// `ios`·`android`)일 때 device_id 가 가장 작은 하나만 — 맥이 있으면 맥이 한다(동시 시작을 줄임, 겹치면 epoch_taken 길).
fn self_starter(s: &Shared, me: &str, others: &[String]) -> bool {
    if !s.config.no_duty {
        return true;
    }
    let Ok(d) = s.directory.read() else {
        return false;
    };
    let mobile = |id: &str| {
        d["people"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["devices"].as_array())
            .flatten()
            .any(|v| v["device_id"] == id && matches!(v["os"].as_str(), Some("ios" | "android")))
    };
    others.iter().all(|o| mobile(o) && me < o.as_str())
}

/// `self_start` 행의 group_info 답: epoch 가 있으면 relay 에 self 그룹이 이미 있다(self 는 늘 멤버라 있으면 epoch 가 온다) —
/// 시작하지 않고 행을 뺀다(duty Add·Welcome 길). 없으면 잎 자격 내 다른 기기의 KeyPackage 를 가져와 시작한다(이어지는 길은 보통
/// 시작과 같음: start → Add Commit → 확정에서 행 제거). 가져오기는 행마다 [`TASK_TRIES`] 번까지.
async fn self_start_with(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    frame: &Value,
) -> Result<(), End> {
    let c = crate::mls_conn::conv(&s.config.user, &s.config.user);
    let on_relay = frame.get("epoch").is_some_and(|e| !e.is_null());
    if on_relay || crate::mls_conn::load(m, &c.gid).is_some() {
        tracing::info!(
            on_relay,
            device = s.config.keys.device_id().as_str(),
            gid = %gid8(&c.gid),
            "self 그룹이 이미 있다 — 시작하지 않음"
        );
        let _ = s.store.remove(seq);
        return Ok(());
    }
    let me = s.config.keys.device_id().as_str().to_owned();
    let targets = crate::mls_conn::claim_targets(&dir_view(s), &c, &me);
    let tries = s.rejoin_fails.lock().map_or(u32::MAX, |mut f| {
        let n = f.entry(seq).or_insert(0);
        *n += 1;
        *n
    });
    if targets.is_empty() || tries > TASK_TRIES {
        let _ = s.store.remove(seq);
        return Ok(());
    }
    tracing::info!(
        n = targets.len(),
        device = s.config.keys.device_id().as_str(),
        gid = %gid8(&c.gid),
        "새 계정 self 그룹 시작 — 내 다른 기기 KeyPackage 가져옴"
    );
    if !send_text(
        ws,
        json!({"t": "key_packages.claim", "device_ids": targets}).to_string(),
    )
    .await
    {
        return Err(End::AfterReady);
    }
    *boot = Some(Boot::Claiming {
        seq,
        since: Instant::now(),
        add_only: false,
        tries: 0,
    });
    Ok(())
}

/// `rejoin_needed` 의 대화에 잃은 글 표시(§12-27 ⓐ): 그 대화에서 마지막으로 연 글의 시각, 없으면 지금. 다시 들어간 뒤
/// `ConversationSync{state: None, lost_since}` 로 실린다(이미 있으면 더 이른 쪽이 남는다).
fn note_rejoin_lost(s: &Shared, m: &Mls, gid: &str) {
    let Some(gid_b) = crate::mls_conn::gid_of_header(gid) else {
        return;
    };
    let st = m.provider.storage();
    let at = st.recv_at(&gid_b).ok().flatten().unwrap_or(s.clock.now().0);
    let _ = st.put_lost(&gid_b, at);
}

/// `rejoin_needed`(§5a)의 그룹 하나를 다시 들어가는 행으로: group 은 `update` 행(task rejoin), pair·self 는 기기 단위 일
/// (받는 주소 = 이 기기의 그 그룹 상대 — 옛 그룹이나 남겨 둔 대화 주소로). 같은 그룹이 이미 다시 들어가는 중이면 그대로.
fn enqueue_rejoin(s: &Shared, m: &Mls, gid: &str) {
    let Some(gid_b) = crate::mls_conn::gid_of_header(gid) else {
        return;
    };
    if gid_b == gid.as_bytes() {
        if s.rejoining.lock().is_ok_and(|r| r.contains_key(gid)) {
            return;
        }
        // 같은 그룹의 스스로 다시 들기 행이 이미 큐에 있다(물러서 기다리는 중일 수 있음) — 새 행을 더하지 않고 그 행을 지금
        // 다시 하게 당긴다(#599 ② — 두 external commit 이 나가지 않게, 물러섬만큼 늦지 않게).
        let queued = s.store.items().is_ok_and(|items| {
            items
                .iter()
                .any(|i| rejoin_row_gid(s, i.seq).as_deref() == Some(gid))
        });
        if queued {
            if let Ok(mut n) = s.rejoin_now.lock() {
                n.insert(gid.to_owned());
            }
            s.wake.notify_one();
            return;
        }
        enqueue_group_row(
            s,
            m,
            gid,
            "update",
            json!({}),
            json!({"op": "update", "task": "rejoin"}),
        );
        return;
    }
    let dir = dir_view(s);
    let peer = match crate::mls_conn::load(m, &gid_b) {
        Some(g) => Some(task_peer(s, &dir, &g)),
        None => m
            .provider
            .storage()
            .conv(&gid_b)
            .ok()
            .flatten()
            .map(|a| user_part(&a))
            // 이 기기가 처음 보는 pair·self(g025f — 새 기기·데이터를 잃은 기기에 relay 가 표시): gid 가 (나, 그 사람)에서 나온다.
            .or_else(|| {
                dir.users()
                    .into_iter()
                    .find(|u| crate::mls_conn::conv(&s.config.user, u).gid == gid_b)
            }),
    };
    let Some(peer) = peer.filter(|p| crate::mls_conn::conv(&s.config.user, p).gid == gid_b) else {
        if s.directory.read().map_or(true, |d| d.is_null()) {
            tracing::info!(gid, "다시 들기 — 디렉터리 전이라 미룸(rejoin_unknown)");
            if let Ok(mut u) = s.rejoin_unknown.lock() {
                if !u.iter().any(|g| g == gid) {
                    u.push(gid.to_owned());
                }
            }
            return;
        }
        tracing::info!(gid, "다시 들어갈 대화를 모른다 — 건너뜀");
        return;
    };
    // 그 대화의 다시 들기 일이 이미 큐에 있다(물러서 기다리는 중일 수 있음) — 그 행을 지금 다시 하게 당긴다(#1531: 옛 기기
    // 자리가 빠졌다는 알림을 받고도 물러섬만큼 늦던 것. 그룹의 #599 ② 와 같은 길).
    if pair_rejoin_queued(s, &gid_b) {
        tracing::info!(
            gid,
            "다시 들기 행이 이미 큐에 — 지금 다시 하게 당김(rejoin_now)"
        );
        if let Ok(mut n) = s.rejoin_now.lock() {
            n.insert(gid.to_owned());
        }
        s.wake.notify_one();
        return;
    }
    push_task_row(s, gid, &peer, "rejoin", s.config.keys.device_id().as_str());
}

/// 내 external commit 의 확정을 기다리며 그 그룹의 글을 쥐는 상한 = relay 의 확정 창. 연결된 투표자가 다 답하면 수십 ms 안에
/// 확정되지만, 붙어 있으면서 아직 답하지 않은 투표자가 있으면 relay 는 창 끝까지 확정하지 않는다. 그 투표자가 끝내 조용한
/// 갈래(relay 의 침묵 상한 5분)는 덮지 않는다 — 그때는 창 뒤에 글이 나가 거절될 수 있다(옛 동작).
const REJOIN_HOLD: Duration = Duration::from_secs(lodelai_protocol::constants::MLS_VOTE_WINDOW_S);

/// 그 그룹에 낸 내 external commit 이 아직 결과를 못 받았나(낸 지 [`REJOIN_HOLD`] 안, 신호를 받아 둔 것은
/// [`due_rejoin_lost`] 가 걷을 때까지 — [`rejoin_holds`]).
fn rejoin_unsettled(s: &Shared, gid: &str) -> bool {
    let pending = s.rejoining.lock().is_ok_and(|r| r.contains_key(gid));
    let Ok(mut sent) = s.rejoin_sent.lock() else {
        return false;
    };
    if !pending {
        sent.remove(gid);
        drop(sent);
        // 걷고 새로 드는 중(#1745) — 새 external commit 을 낼 때까지.
        return s.rejoin_redo.lock().is_ok_and(|mut d| {
            let holds = d.get(gid).is_some_and(|at| at.elapsed() < REJOIN_HOLD);
            if !holds {
                d.remove(gid);
            }
            holds
        });
    }
    sent.get(gid)
        .is_some_and(|(at, signaled)| rejoin_holds(at.elapsed(), *signaled))
}

/// 그 그룹을 걷고 새로 드는 중이거나(#1745) 낸 external commit 이 결과를 기다리나 — [`pick_row`] 가 그 그룹의 다시 들기 행을
/// 막힌 같은 대상 글 너머로 보낼지 정한다.
fn rejoin_in_hand(s: &Shared, gid: &str) -> bool {
    s.rejoin_redo.lock().is_ok_and(|d| d.contains_key(gid))
        || s.rejoining.lock().is_ok_and(|r| r.contains_key(gid))
}

/// 낸 지 `age` 된 내 external commit 때문에 그 그룹의 글을 아직 쥐나. 창 안이면 쥔다. 창이 지났어도 그 사이 relay 의 다시 들기
/// 신호를 받아 뒀으면([`rejoin_lost`] 가 곧 걷고 다시 든다) 글이 그보다 먼저 나가 거절되지 않게 더 쥔다 — 걷기가 돌지 못하는
/// 때에 영영 쥐지 않게 창의 두 배까지만.
fn rejoin_holds(age: Duration, signaled: bool) -> bool {
    age < REJOIN_HOLD || (signaled && age < REJOIN_HOLD * 2)
}

/// 결과를 놓친 다시 들기인가(#1745): relay 의 다시 들기 신호가 그 그룹으로 **또** 왔고(`signaled` — 「너는 아직 잎이 아니다」),
/// 낸 지 확정 창이 지났다. 신호 없이 창만 지난 것은 아니다 — relay 는 조용한 투표자를 5분, 길게는 1시간까지 기다리므로
/// 곧 확정될 맞는 상태일 수 있다. 창 안의 신호도 아니다 — 확정 전이면 relay 는 아직 잎이 아니라고 답한다.
fn rejoin_lost(age: Duration, signaled: bool) -> bool {
    signaled && age >= REJOIN_HOLD
}

/// relay 의 `rejoin_needed` 가 왔다(#1745). 그 그룹에 결과를 기다리는 내 external commit 이 있으면 신호를 적어 두고, 이미 확정
/// 창이 지났으면 결과(무효)를 끊긴 사이 놓친 것으로 보고 걷는다 — 뒤따르는 [`enqueue_rejoin`] 이 다시 든다. 안 걷으면 표시가
/// 남아 다시 들기 신호·큐 행이 다 물러서, 그 그룹이 조용한 동안(남의 Commit 확정 — #645 — 이 없으면) 앱을 다시 켤 때까지
/// 다시 들지 못한다. relay 가 준 신호에만 건다 — 클라이언트 스스로 부르는 [`enqueue_rejoin`] 은 근거가 아니다.
fn rejoin_signaled(s: &Shared, m: &Mls, gid: &str) {
    if !s.rejoining.lock().is_ok_and(|r| r.contains_key(gid)) {
        return;
    }
    let lost = s
        .rejoin_sent
        .lock()
        .is_ok_and(|mut t| match t.get_mut(gid) {
            Some((at, signaled)) => {
                *signaled = true;
                rejoin_lost(at.elapsed(), true)
            }
            // 낸 때를 모른다(표시와 같이 쓰므로 없을 일이 아니다) — 기다릴 근거가 없다.
            None => true,
        });
    if lost {
        rejoin_abandon(s, m, gid);
    }
}

/// 창 안에 신호를 받아 둔 다시 들기 중 창이 지난 것을 걷고 다시 든다(#1745). 신호는 접속 때 바로 오는데 그때는 대개 창 안이라
/// [`rejoin_signaled`] 가 못 걷는다 — 다음 신호는 다음 접속에나 오므로 여기서 마저 본다.
fn due_rejoin_lost(s: &Shared, m: &Mls) {
    let due: Vec<String> = s.rejoin_sent.lock().map_or_else(
        |_| Vec::new(),
        |t| {
            t.iter()
                .filter(|(_, (at, signaled))| rejoin_lost(at.elapsed(), *signaled))
                .map(|(g, _)| g.clone())
                .collect()
        },
    );
    for gid in due {
        if !s.rejoining.lock().is_ok_and(|r| r.contains_key(&gid)) {
            if let Ok(mut t) = s.rejoin_sent.lock() {
                t.remove(&gid);
            }
            continue;
        }
        rejoin_abandon(s, m, &gid);
        enqueue_rejoin(s, m, &gid);
    }
}

/// 결과를 놓친 내 external commit 을 걷는다: 표시를 지우고 보낼 때 merge 한 상태를 버린다(거절된 다시 들기와 같다). 그 뒤
/// [`enqueue_rejoin`] 이 새 다시 들기 행을 넣는다. 그 전부터 큐에 있던 그 그룹 글은 새 행보다 앞이라, 새 external commit 을
/// 낼 때까지 [`Shared::rejoin_redo`] 로 쥔다(안 쥐면 로컬 그룹이 없어 바로 `unroutable` 로 끝난다).
fn rejoin_abandon(s: &Shared, m: &Mls, gid: &str) {
    tracing::warn!(
        gid,
        "다시 들기의 결과를 놓침(확정 창이 지나도록 relay 는 잎이 아니라고 함) — 걷고 다시 듦"
    );
    if let Ok(mut r) = s.rejoining.lock() {
        r.remove(gid);
    }
    if let Ok(mut t) = s.rejoin_sent.lock() {
        t.remove(gid);
    }
    if let Ok(mut d) = s.rejoin_redo.lock() {
        d.insert(gid.to_owned(), Instant::now());
    }
    crate::mls_conn::drop_group(m, gid.as_bytes());
}

/// 그 행이 「내 external commit 의 확정」을 기다리나(#1733): 그룹 대상(`+<gid>@…`)의 행이고, 그 다시 들기 행 자체가 아니며,
/// 그 그룹의 결과가 아직 안 왔다. [`pick_row`] 가 「다시 들기 기다림」으로 세어 그 대상만 막는다.
///
/// `rejoin_row` 는 행 평문을 읽어야 알 수 있어 맨 뒤에만 부른다 — 그룹 대상이고 그 그룹이 기다릴 때만(틱마다 큐의 모든 행을 읽지 않게).
fn waits_rejoin_result(
    peer: Option<&str>,
    rejoin_row: impl FnOnce() -> bool,
    unsettled: impl Fn(&str) -> bool,
) -> bool {
    peer.and_then(|p| p.strip_prefix('+'))
        .map(|p| p.split('@').next().unwrap_or(p))
        .is_some_and(unsettled)
        && !rejoin_row()
}

/// 그 행이 group 다시 들어가기(`update` task rejoin)면 그 gid.
fn rejoin_row_gid(s: &Shared, seq: i64) -> Option<String> {
    let (p, _) = head_plain(s, seq)?;
    rejoin_gid_of(&p)
}

/// 큐에 `gid` 그룹의 스스로 다시 들기 행이 있다 — 그 사이 로컬 그룹이 없어도(external commit 이 확정 전 Commit 때문에
/// `stale_epoch` 로 물러나 버린 상태) 그 그룹에 보낼 글은 그 행 뒤에 줄 선다(g025 11-04 Crew5 — 조용한 거절 대신 기다림).
pub(crate) fn rejoin_queued(store: &Store, gid: &str) -> bool {
    store.items().is_ok_and(|items| {
        items.iter().any(|i| {
            matches!(store.plain_of(i.seq), Ok(Some(Some(p)))
                if serde_json::from_str::<Value>(&p).ok().as_ref().and_then(rejoin_gid_of).as_deref() == Some(gid))
        })
    })
}

/// 큐에 `gid` 그룹의 만들기(`create`) 행이 있다 — 처음 멤버의 KeyPackage 가져오기가 상한(짧은 `rate_limited`) 등으로
/// 물러서 로컬 그룹이 아직 없어도 그 그룹에 보낼 글은 만들기 행 뒤에 줄 선다(g025c — 말없이 거절하던 것, 까닭은 그
/// 만들기 행의 물러섬 그대로).
pub(crate) fn create_queued(store: &Store, gid: &str) -> bool {
    store.items().is_ok_and(|items| {
        items.iter().any(|i| {
            matches!(store.plain_of(i.seq), Ok(Some(Some(p)))
            if serde_json::from_str::<Value>(&p).ok().is_some_and(|p| {
                p.get("group_op").and_then(Value::as_str) == Some("create")
                    && crate::group_io::group_context(&p).as_deref() == Some(gid)
            }))
        })
    })
}

/// 행 평문이 스스로 다시 들기(group `update`, task rejoin)면 그 그룹 id.
fn rejoin_gid_of(p: &Value) -> Option<String> {
    let task = p
        .pointer("/body/text")
        .and_then(Value::as_str)
        .and_then(|t| serde_json::from_str::<Value>(t).ok())?;
    (p.get("group_op").and_then(Value::as_str) == Some("update")
        && task.get("task").and_then(Value::as_str) == Some("rejoin"))
    .then(|| crate::group_io::group_context(p))
    .flatten()
}

/// `group_info.get` 을 보내고 답을 기다린다.
async fn ask_group_info(
    ws: &mut Ws,
    boot: &mut Option<Boot>,
    seq: i64,
    gid: &str,
) -> Result<bool, ()> {
    if !send_text(ws, json!({"t": "group_info.get", "group": gid}).to_string()).await {
        return Err(());
    }
    *boot = Some(Boot::Rejoin {
        seq,
        since: Instant::now(),
        fetching: false,
    });
    Ok(false)
}

/// 그 행이 `group_info.get` 으로 묻는 그룹 id(헤더 값) — 답(`group_info.group`)을 행에 맞추는 열쇠(#2225). 기기 일 행
/// (다시 들기·내 기기 그룹 시작)은 그 대화의 그룹, group `update` 행은 그 그룹.
/// #2266 그 행이 봉인되는 MLS 그룹 id(헤더 값): group 은 그 그룹, 사람 앞 글·기기 일 행은 그 1:1(나와 상대) 그룹.
fn row_mls_gid(s: &Shared, seq: i64) -> Option<String> {
    let (p, to) = head_plain(s, seq)?;
    if let Some(g) = crate::group_io::group_context(&p) {
        return Some(g);
    }
    (!to.starts_with('+')).then(|| {
        crate::mls_conn::header_of(&crate::mls_conn::conv(&s.config.user, &user_part(&to)).gid)
    })
}

fn rejoin_ask_gid(s: &Shared, seq: i64) -> Option<String> {
    let (p, to) = head_plain(s, seq)?;
    if p.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
        let c = crate::mls_conn::conv(&s.config.user, &user_part(&to));
        return Some(crate::mls_conn::header_of(&c.gid));
    }
    crate::group_io::group_context(&p)
}

/// 다시 들기 행의 그룹 id 바이트와 대화 주소(상태 알림 #1479): 기기 일 행은 그 대화의 상대(self 는 나), group 은 그룹 대화 주소.
fn rejoin_row_conv(s: &Shared, plain: &Value, to: &str) -> (Option<Vec<u8>>, String) {
    if plain.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
        return (
            Some(crate::mls_conn::conv(&s.config.user, &user_part(to)).gid),
            to.to_owned(),
        );
    }
    match crate::group_io::group_context(plain) {
        Some(g) => {
            let conv = crate::mls_conn::group_conversation(g.as_bytes(), server_of(&s.me_address));
            (Some(g.into_bytes()), conv)
        }
        None => (None, String::new()),
    }
}

/// 다시 들기 행의 다음 물러섬(2초부터 두 배씩 [`BOOT_BACKOFF`] 까지)과 그 행이 잇달아 물러선 횟수.
fn rejoin_backoff(s: &Shared, seq: i64) -> (Boot, u32) {
    let n = s.rejoin_fails.lock().map_or(0, |mut f| {
        let n = f.entry(seq).or_insert(0);
        *n += 1;
        *n
    });
    let wait = REJOIN_RETRY_FIRST
        .saturating_mul(1 << n.saturating_sub(1).min(5))
        .min(BOOT_BACKOFF);
    let b = Boot::Backoff {
        seq,
        until: Instant::now() + wait,
        tries: 0,
        limited: None,
    };
    (b, n)
}

/// GroupInfo 를 못 얻었다(#2225 — 답이 [`crate::Config::group_info_wait`] 안에 안 옴·큰 GroupInfo 를 못 받음): 로그를 남기고
/// 물러선 `Boot` 를 돌려준다. 예전엔 말없이 30초마다 끝없이 다시 물었다. 같은 그룹에서 이어지면 만들지 못한 때와 같은 길
/// ([`rejoin_failed`])로 그 대화에 「서버에서 다시 받는 중」([`crate::mls_store::GroupState::RejoinWaiting`])을 알린다 — 세는
/// 것은 그룹 id 별이라 행이 새로 들어와도 이어 센다. 행은 두고 물러서며 계속 묻는다(지우면 줄 선 그 그룹 글이 옛 epoch 로
/// 나가 거절된다). 들어가면 [`rejoin_state_clear`] 가 걷는다.
async fn rejoin_no_info(s: &Shared, seq: i64, why: &'static str) -> Result<Boot, End> {
    let (b, n) = rejoin_backoff(s, seq);
    tracing::warn!(
        seq,
        n,
        why,
        "다시 들어갈 GroupInfo 를 얻지 못함 — 물러섰다 다시 물음"
    );
    if let Some((plain, to)) = head_plain(s, seq) {
        if let (Some(gid), conversation) = rejoin_row_conv(s, &plain, &to) {
            rejoin_failed(
                s,
                &gid,
                &conversation,
                crate::mls_conn::RejoinFail::NoInfo,
                false,
            )
            .await?;
        }
    }
    Ok(b)
}

/// 다시 들기·내 기기 그룹 시작 행의 한 걸음(#2225): 받아 둔 GroupInfo 답이 있으면 그것으로 이어 가고, 답을 기다리는 중이면
/// 그대로 두고, 앞 물음에 답이 없었으면 물러서고(시작 행은 바로 다시 물음), 아니면 묻는다.
async fn rejoin_step(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    gid: &str,
    self_start: bool,
) -> Result<bool, ()> {
    let answer = s
        .rejoin_answers
        .lock()
        .ok()
        .and_then(|mut a| a.remove(&seq));
    if let Some(frame) = answer {
        *boot = None;
        let r = if self_start {
            self_start_with(s, ws, m, boot, seq, &frame).await
        } else {
            rejoin_with(s, ws, m, boot, seq, &frame).await
        };
        return r.map(|()| false).map_err(|_| ());
    }
    match boot {
        Some(b) if b.awaiting(s.config.group_info_wait) => return Ok(false),
        Some(Boot::Rejoin { .. }) if !self_start => {
            *boot = Some(rejoin_no_info(s, seq, "no_answer").await.map_err(|_| ())?);
            return Ok(false);
        }
        _ => {}
    }
    ask_group_info(ws, boot, seq, gid).await
}

/// `group_info` 답으로 external commit(§4-5·§5b): pair·self 는 Handshake 를 바로 보내고 ack 를 기다리고, group 은 행을 그
/// Commit 으로 봉인한다(2단계 확정은 [`group_result`]). GroupInfo 가 없으면(멤버 아님·그룹 없음) 그 행을 뺀다.
async fn rejoin_with(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    seq: i64,
    frame: &Value,
) -> Result<(), End> {
    let Some((plain, to)) = head_plain(s, seq) else {
        return Ok(());
    };
    // external commit 을 만들지 못했다 — 받은 GroupInfo 의 트리에 끊긴 잎(내 옛 기기 등)이 남아 잎 검사가 Retry 인 경우가 보통이고,
    // 남은 멤버가 곧 빼 준다(#577 §9 ③ — external commit 에는 남의 잎 Remove 를 실을 수 없다). 2초부터 두 배씩, 60초까지.
    let backoff = |boot: &mut Option<Boot>| {
        let (b, n) = rejoin_backoff(s, seq);
        *boot = Some(b);
        n
    };
    let (row_gid, conversation) = rejoin_row_conv(s, &plain, &to);
    // 큰 GroupInfo(§5c) — 받아 채운 뒤 다시 여기로. 그동안 Rejoin 을 새로 둬 다시 묻지 않게.
    if frame.pointer("/group_info/blob").is_some() {
        if let Ok(mut j) = s.blob_jobs.lock() {
            j.push_back(BlobJob::GroupInfo {
                seq,
                frame: frame.clone(),
            });
        }
        tracing::info!(seq, "다시 들어갈 GroupInfo 가 커서 따로 받아 온다");
        *boot = Some(Boot::Rejoin {
            seq,
            since: Instant::now(),
            fetching: true,
        });
        return Ok(());
    }
    let gi = frame
        .pointer("/group_info/data")
        .and_then(Value::as_str)
        .and_then(|d| lodelai_crypto::encoding::decode(d, "group_info").ok());
    let Some(gi) = gi else {
        tracing::info!("다시 들어갈 GroupInfo 가 없다(멤버 아님·그룹 없음) — 그만둠");
        let _ = s.store.remove(seq);
        // #2222 닫혔던 1:1 — relay 에 그 그룹이 없다. 로컬 옛 그룹을 걷어 다음 보내기가 처음 열기로 흐르게 한다. relay 답 하나만으로는
        // 걷지 않는다: 1:1 이고 로컬 그룹의 상대 잎이 모두 디렉터리의 산 기기가 아닐 때만.
        if plain.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
            let c = crate::mls_conn::conv(&s.config.user, &user_part(&to));
            if let Ok(mut p) = s.pair_probe.lock() {
                p.remove(&c.gid);
            }
            if let Some(g) = crate::mls_conn::load(m, &c.gid) {
                // 상대가 아직 떠난 채면(받을 기기 없음) 걷지 않는다 — 끊겼던 이 기기가 떠나기 전 봉투를 열 수 있어야 한다.
                let dir = dir_view(s);
                let back =
                    !crate::mls_conn::claim_targets(&dir, &c, s.config.keys.device_id().as_str())
                        .is_empty();
                if back && crate::mls_conn::pair_peer_gone(&dir, &c, &g, &s.config.user) {
                    tracing::info!(
                        group = %crate::mls_conn::header_of(&c.gid),
                        epoch = g.epoch().as_u64(),
                        "닫혔던 1:1 — 로컬 옛 그룹을 걷음(근거: GroupInfo 없음, #2222). 다음 보내기는 처음 열기로"
                    );
                    crate::mls_conn::drop_group(m, &c.gid);
                    s.wake.notify_one();
                }
            }
        }
        // 더 묻지 않는다 — 알려 둔 상태도 걷는다(#1479).
        if let Some(g) = &row_gid {
            rejoin_state_clear(s, g).await?;
        }
        // 다시 들 수 없다 — 쥐고 있던 못 엶 보고를 지금 계약대로 낸다(다시 보냄 → 마지막 보고 → '열지 못함'이 이때는 사실이다).
        // 어느 대화의 행인지 여기선 가리지 않고 쥔 것을 모두 푼다(다른 대화 것은 조금 일찍 보고될 뿐, 흘림·상한은 같다).
        if let Ok(mut q) = s.unreadable_queue.lock() {
            q.release_all();
        }
        return Ok(());
    };
    let dir = dir_view(s);
    // 겹친 다시 들어가기(#577 — rejoin_needed·주기 검사·거절 뒤 재시도가 같은 대화에 행을 둘 넣음): 이 행을 넣은 뒤 같은 대화의
    // 다시 들어가기가 이미 끝났으면 이 행은 뺀다. 두 번째 external commit 은 맞는 상태를 먼저 지우고, 거절되면 그 대화를 잃었다.
    let made = plain
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|t| lodelai_effects::UnixMillis::parse_rfc3339(t).ok())
        .map(|t| t.0);
    let done_after = |gid: &[u8]| {
        s.rejoined
            .lock()
            .ok()
            .and_then(|r| r.get(gid).copied())
            .zip(made)
            .is_some_and(|(done, made)| done >= made)
    };
    if plain.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
        let c = crate::mls_conn::conv(&s.config.user, &user_part(&to));
        // #2222 보내기 전에 물어본 것 — relay 에 그 그룹이 있다. 다시 들지 않고(상대 새 기기가 스스로 들어온다) 그 글을 지금처럼 봉한다.
        let probing = s
            .pair_probe
            .lock()
            .is_ok_and(|p| matches!(p.get(&c.gid), Some((Some(q), _)) if *q == seq));
        if probing {
            tracing::info!("닫혔던 1:1 을 물어보니 relay 에 그룹이 있다 — 그대로 보냄(#2222)");
            if let Ok(mut p) = s.pair_probe.lock() {
                p.insert(c.gid.clone(), (None, Instant::now()));
            }
            let _ = s.store.remove(seq);
            s.wake.notify_one();
            return Ok(());
        }
        if done_after(&c.gid) {
            tracing::info!("겹친 다시 들어가기 — 뺌");
            let _ = s.store.remove(seq);
            return Ok(());
        }
        let Some(msg_id) = new_msg_id(s) else {
            backoff(boot);
            return Ok(());
        };
        let f = match crate::mls_conn::rejoin_pair(m, &boot_head(s, &to, &msg_id), &dir, &gi, &c) {
            Ok(f) => f,
            Err(fail) => {
                let n = backoff(boot);
                tracing::info!(
                    seq,
                    n,
                    ?fail,
                    "다시 들어가기(external commit)를 만들지 못함 — 물러섬"
                );
                let asked = crate::mls_conn::rejoin_asked_mark(m, &c.gid);
                return rejoin_failed(s, &c.gid, &conversation, fail, asked).await;
            }
        };
        if !send_text(ws, f).await {
            return Err(End::AfterReady);
        }
        *boot = Some(Boot::Committing {
            seq,
            msg_id,
            gid: c.gid,
        });
        return Ok(());
    }
    let Some(gid) = crate::group_io::group_context(&plain) else {
        let _ = s.store.remove(seq);
        return Ok(());
    };
    // 같은 그룹의 external commit 이 이미 나가 있어도 겹친 것이다(그 결과를 기다린다).
    if s.rejoining.lock().is_ok_and(|r| r.contains_key(&gid)) || done_after(gid.as_bytes()) {
        tracing::info!(gid, "겹친 다시 들어가기 — 뺌");
        let _ = s.store.remove(seq);
        return Ok(());
    }
    let (f, epoch, hash) =
        match crate::mls_conn::rejoin_group(m, &s.config.keys, &dir, &gi, &gid, &plain) {
            Ok(x) => x,
            Err(fail) => {
                let n = backoff(boot);
                tracing::info!(
                    seq,
                    n,
                    ?fail,
                    "다시 들어가기(external commit)를 만들지 못함 — 물러섬"
                );
                let asked = crate::mls_conn::rejoin_asked_mark(m, gid.as_bytes());
                return rejoin_failed(s, gid.as_bytes(), &conversation, fail, asked).await;
            }
        };
    let _ = crate::mls_conn::put_commit_meta(
        m,
        gid.as_bytes(),
        epoch,
        &hash,
        "update",
        &s.me_address,
        None,
    );
    if let Ok(mut r) = s.rejoining.lock() {
        r.insert(gid.clone(), (epoch, hash));
    }
    if let Ok(mut t) = s.rejoin_sent.lock() {
        t.insert(gid.clone(), (Instant::now(), false));
    }
    if let Ok(mut d) = s.rejoin_redo.lock() {
        d.remove(&gid);
    }
    if !seal_or_blob(s, seq, &f) {
        tracing::warn!("external commit 봉인 저장 실패");
    }
    Ok(())
}

/// 다시 들어가기(external commit)를 못 만들었다(#1479). 디렉터리가 한 번 빠졌을 수 있으니 당겨 오고(#725 와 같은 규칙 — 같은
/// 그룹 두 번째부터, 10초에 한 번), 같은 까닭이 이어지면 그 대화에 상태를 알린다(같은 상태는 한 번만): 보통은
/// [`REJOIN_STATE_AFTER`] 번째에, 산 기기인데 사슬이 아직인 까닭은 처음 못 만든 때부터 [`crate::mls::RETRY_MAX_MS`] 뒤에. 까닭이
/// 다른 갈래로 바뀌면 알려 둔 상태를 걷고 새로 센다. 다시 묻기는 호출자가 물러섬으로 이어 간다.
async fn rejoin_failed(
    s: &Shared,
    gid: &[u8],
    conversation: &str,
    fail: crate::mls_conn::RejoinFail,
    asked: bool,
) -> Result<(), End> {
    let now_ms = s.clock.now().0;
    let key = format!("rejoin:{}", crate::mls_conn::header_of(gid));
    if s.dir_pulls
        .lock()
        .is_ok_and(|mut p| retry_pull(&mut p, &key, now_ms))
    {
        tracing::info!("디렉터리를 당겨 온다(다시 들어가기 물러섬)");
        if let Ok(mut v) = s.out_frames.lock() {
            v.push(json!({"t": "directory.list"}).to_string());
        }
    }
    let Some(plan) = fail.plan().filter(|_| !conversation.is_empty()) else {
        return Ok(());
    };
    // #2448 사람이 「다시 잇기」를 누른 대화(표식 = [`crate::mls_conn::rejoin_asked_mark`]): 받은 GroupInfo 가 검사에서 떨어져도
    // 행은 물러서며 계속 다시 들고 시도마다 같은 검사를 지난다 — 또 누를 단추(stalled_server) 대신 「다시 잇는 중」(rejoin_waiting).
    // 안 누른 길(스스로 다시 들기)은 그대로 stalled_server.
    let plan = crate::mls_conn::asked_plan(plan, asked);
    // (걷을 대화, 새로 알릴 상태)
    let (lift, tell) = {
        let Ok(mut w) = s.rejoin_waiting.lock() else {
            return Ok(());
        };
        let fresh = RejoinWait {
            plan,
            since: now_ms,
            count: 0,
            told: None,
        };
        let e = w.entry(gid.to_vec()).or_insert_with(|| fresh.clone());
        let mut lift = None;
        if e.plan != plan {
            lift = e.told.take();
            *e = fresh;
        }
        e.count += 1;
        let due = if plan.1 {
            now_ms.saturating_sub(e.since) >= crate::mls::RETRY_MAX_MS
        } else {
            e.count >= REJOIN_STATE_AFTER
        };
        let tell = (due && e.told.is_none()).then(|| {
            e.told = Some(conversation.to_owned());
            plan.0
        });
        (lift, tell)
    };
    // 까닭이 바뀌어 걷는 것과 새 상태가 한 번에 오면 새 상태만 알린다(같은 대화의 값을 덮는다).
    if let Some(state) = tell {
        tracing::warn!(
            state = state.as_str(),
            ?fail,
            "다시 들어가기가 계속 안 됨 — 상태를 알림"
        );
        emit(
            s,
            Inbound::ConversationSync {
                conversation: conversation.to_owned(),
                state: Some(state),
                lost_since: None,
            },
        )
        .await?;
    } else if let Some(conversation) = lift {
        emit(
            s,
            Inbound::ConversationSync {
                conversation,
                state: None,
                lost_since: None,
            },
        )
        .await?;
    }
    Ok(())
}

/// 끊긴 잎 때문에 못 들고 있는 대화([`crate::mls_store::GroupState::WaitingMember`] 갈래로 기록된 것)의 다시 들기 행을 지금
/// 다시 하게 당긴다(#1543 — `rejoin_needed` 와 같은 길: [`Shared::rejoin_now`]).
fn pull_waiting_member(s: &Shared) {
    let gids: Vec<String> = s.rejoin_waiting.lock().map_or_else(
        |_| Vec::new(),
        |w| {
            w.iter()
                .filter(|(_, r)| r.plan.0 == crate::mls_store::GroupState::WaitingMember)
                .map(|(gid, _)| crate::mls_conn::header_of(gid))
                .collect()
        },
    );
    if gids.is_empty() {
        return;
    }
    tracing::info!(
        n = gids.len(),
        "새 폐기 기록 — 물러서 있던 다시 들기를 당김"
    );
    if let Ok(mut n) = s.rejoin_now.lock() {
        n.extend(gids);
    }
    s.wake.notify_one();
}

/// 다시 들어갔거나 그만뒀다 — [`rejoin_failed`] 의 기록을 지우고, 알려 둔 상태가 있으면 걷는다.
async fn rejoin_state_clear(s: &Shared, gid: &[u8]) -> Result<(), End> {
    let was = s.rejoin_waiting.lock().ok().and_then(|mut w| w.remove(gid));
    if let Some(conversation) = was.and_then(|w| w.told) {
        emit(
            s,
            Inbound::ConversationSync {
                conversation,
                state: None,
                lost_since: None,
            },
        )
        .await?;
    }
    Ok(())
}

/// #1479 뒤늦은 폐기 증명: 방금 받은 디렉터리로, 이 기기가 건 메일 확인 끊기로 끊겼는데 증명이 없는 내 옛 기기 하나에 폐기
/// 증명을 서명해 보낸다(`device.revoke{device_id, proof}` — relay 기능 `late_revoke_proof` 가 있을 때만, 한 번에 하나, 답을
/// 받은 뒤 다음 디렉터리에서 다음 것). 서명할 기기는 [`keys::late_proof_targets`] — 끊기를 걸 때 적어 둔 대상 ∩ relay 목록.
///
/// 적어 둔 것이 하나도 없는 끊기(이 칸이 생기기 전에 걸었거나, 걸기 답을 못 받고 다시 켠 것)는 relay 목록을 받아 적되,
/// 이 기기가 내 다른 기기의 서명을 받지 않은 뿌리일 때만이고, 서명해 준 기기와 그 아래는 뺀다(근거가 relay 말뿐이라).
async fn late_proof_step(s: &Shared, frame: &Value) -> Result<(), End> {
    use std::sync::atomic::Ordering;
    if !s.late_proof.load(Ordering::SeqCst) {
        return Ok(());
    }
    let (me, my_device) = (s.config.user.as_str(), s.config.keys.device_id());
    let my_device = my_device.as_str();
    let step = || -> crate::Result<Option<String>> {
        s.store.seed_certified(my_device)?;
        let relay = keys::recovery_cut_by(frame, me, my_device);
        if relay.is_empty() {
            return Ok(None);
        }
        let certified = s.store.certified()?;
        let pick = |noted: &[crate::outbox::RecoverNoted]| {
            keys::late_proof_targets(noted, &certified, &relay, frame, me, my_device)
        };
        if !s.store.recover_noted_own()? && keys::unsigned_root(frame, me, my_device) {
            let as_cut: Vec<crate::outbox::RecoverNoted> = relay
                .iter()
                .map(|id| crate::outbox::RecoverNoted {
                    device_id: id.clone(),
                    state: "cut".to_owned(),
                    tries: 0,
                    legacy: true,
                })
                .collect();
            s.store.note_recover_legacy(&pick(&as_cut))?;
        }
        let noted = s.store.recover_noted()?;
        for n in &noted {
            if n.state == "scheduled" && relay.contains(&n.device_id) {
                s.store.set_recover_state(&n.device_id, "cut")?;
            }
        }
        if s.late_proof_sent.lock().map_or(true, |g| g.is_some()) {
            return Ok(None);
        }
        let Some(target) = pick(&noted).into_iter().next() else {
            return Ok(None);
        };
        s.store.bump_recover_tries(&target)?;
        Ok(Some(target))
    };
    let target = match step() {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(()),
        Err(e) => {
            tracing::warn!(error = %e, "뒤늦은 폐기 증명 준비 실패");
            return Ok(());
        }
    };
    let proof = keys::revoke_proof(
        &s.config.keys,
        &s.config.server_name,
        &target,
        s.clock.now(),
    );
    if let Ok(mut g) = s.late_proof_sent.lock() {
        *g = Some(target.clone());
    }
    if let Ok(mut v) = s.out_frames.lock() {
        v.push(json!({"t": "device.revoke", "device_id": target, "proof": proof}).to_string());
    }
    tracing::info!(device_id = target, "뒤늦은 폐기 증명에 서명해 보냄");
    emit(s, Inbound::LateProofSigned { device_id: target }).await
}

/// duty 를 행으로 — 이미 된 일(대상이 잎임·이미 빠짐·그 사람 잎 없음)이면 아무것도 하지 않는다. `remove_user` 는 그 사람 잎을 모두
/// 빼는 Commit(디렉터리에 남아 있으면 `leave`, 빠졌으면 `org_left`), `add_device`·`remove_device` 는 group 이면 `update` Commit,
/// pair·self 면 기기 단위 일 행([`task_head`]).
fn run_duty(s: &Shared, m: &Mls, frame: &Value) {
    use crate::mls_rules::Directory as _;
    let (Some(gid), Some(task), Some(subject)) = (
        frame.get("group").and_then(Value::as_str),
        frame.get("task").and_then(Value::as_str),
        frame.get("subject").and_then(Value::as_str),
    ) else {
        return;
    };
    let Some(gid_b) = crate::mls_conn::gid_of_header(gid) else {
        return;
    };
    let Some(g) = crate::mls_conn::load(m, &gid_b) else {
        return;
    };
    let group_kind = gid_b == gid.as_bytes();
    let dir = dir_view(s);
    match task {
        "remove_user" if group_kind => {
            let user = user_part(subject);
            if crate::mls_conn::leaves_of(&dir, &s.store, &g, &user).is_empty() {
                return;
            }
            let op = if dir.devices(&user).is_empty() {
                "org_left"
            } else {
                "leave"
            };
            enqueue_group_row(
                s,
                m,
                gid,
                op,
                json!({"subject": subject}),
                json!({"op": op, "subject": subject}),
            );
        }
        "add_device" | "remove_device" => {
            // #846 (b): relay 는 그 기기 KeyPackage 가 생긴 순간 같은 duty 를 다시 준다 — KP 없음으로 물러선 행을 당긴다.
            if task == "add_device" {
                s.kp_release
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let leaf = crate::mls_conn::leaf_of(&g, subject).is_some();
            if leaf == (task == "add_device") {
                return;
            }
            // #1516: 내 기기 그룹 변경을 쥔 동안 이 디렉터리(내 항목은 받아들인 모습)에 없는 기기는 들이지 않는다 — 일 행을
            // 넣으면 KeyPackage 를 가져와 「디렉터리에 없는 기기」로 버리기를 되풀이한다(그 기기의 KeyPackage 만 닳는다). 풀리면
            // 다시 붙어 relay 가 같은 duty 를 다시 준다.
            if task == "add_device" && !dir.knows(subject) && own_held(s) {
                tracing::info!(
                    subject,
                    "내 기기 목록 변경을 쥔 동안 모르는 기기 들이기는 하지 않음"
                );
                return;
            }
            if group_kind {
                enqueue_group_row(
                    s,
                    m,
                    gid,
                    "update",
                    json!({}),
                    json!({"op": "update", "task": task, "device": subject}),
                );
            } else {
                enqueue_task_row(s, &dir, &g, gid, task, subject);
            }
        }
        _ => tracing::info!(task, "모르는 duty"),
    }
}

/// #1516 내 기기 그룹 변경 반영을 쥐고 있나([`crate::own_hold`] — 사람이 받아들이기로 한 뒤는 아님).
fn own_held(s: &Shared) -> bool {
    s.store
        .own_gate()
        .ok()
        .flatten()
        .is_some_and(|r| r.held.is_some() && r.approved.is_none())
}

/// pair·self 그룹의 기기 단위 일 행을 큐에(받는 주소 = 그 대화의 상대, self 는 나). 같은 일이 이미 큐에 있으면 그대로.
fn enqueue_task_row(
    s: &Shared,
    dir: &crate::keys::DirView,
    g: &openmls::prelude::MlsGroup,
    gid: &str,
    task: &str,
    subject: &str,
) {
    let peer = task_peer(s, dir, g);
    if crate::mls_conn::conv(&s.config.user, &peer).gid != g.group_id().as_slice() {
        return;
    }
    push_task_row(s, gid, &peer, task, subject);
}

/// pair·self 그룹의 상대 사용자(잎 기기의 사용자 중 내가 아닌 사람, 없으면 나 — self).
fn task_peer(s: &Shared, dir: &crate::keys::DirView, g: &openmls::prelude::MlsGroup) -> String {
    use crate::mls_rules::Directory as _;
    let users = dir.users();
    g.members()
        .filter_map(|mem| crate::mls_rules::device_of(&mem.credential))
        .filter_map(|d| {
            users
                .iter()
                .find(|u| dir.devices(u).iter().any(|x| x.device_id == d))
                .cloned()
                .or_else(|| s.store.peer(&d).ok().flatten().map(|p| p.user))
        })
        .find(|u| *u != s.config.user)
        .unwrap_or_else(|| s.config.user.clone())
}

/// 기기 단위 일 행을 큐에(같은 일이 이미 큐에 있으면 그대로).
fn push_task_row(s: &Shared, gid: &str, peer: &str, task: &str, subject: &str) {
    let Some(id) = new_msg_id(s) else {
        return;
    };
    let to = format!("{peer}@{}", server_of(&s.me_address));
    let plain = json!({"kind": TASK_KIND, "msg_id": id, "to": {"address": to}, "task": task, "subject": subject});
    if let Err(e) = s.store.push_with_plain(
        &format!("{TASK_KIND}:{gid}:{task}:{subject}"),
        "send",
        Some(&id),
        Some(peer),
        "",
        Some(&plain.to_string()),
        false,
    ) {
        tracing::warn!(error = %e, task, "기기 단위 일 행 큐 실패");
    }
    s.wake.notify_one();
}

/// 큐 맨 앞의 pair·self 기기 단위 일(§7·§12-15): `add_device` 는 그 기기 KeyPackage 를 가져와 Add, `remove_device` 는 그 잎 Remove,
/// `self_update` 는 내 잎 Update. 확정은 ack 때 merge(2단계 없음). 이미 된 일이면 행을 뺀다.
async fn task_head(
    s: &Shared,
    ws: &mut Ws,
    m: &Mls,
    boot: &mut Option<Boot>,
    item: &outbox::Item,
    plain: &Value,
) -> Result<bool, ()> {
    let task = plain
        .get("task")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let subject = plain
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let to = plain
        .pointer("/to/address")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let c = crate::mls_conn::conv(&s.config.user, &user_part(to));
    let tries = match boot {
        Some(Boot::Backoff { until, .. }) if Instant::now() < *until => return Ok(false),
        Some(Boot::Claiming { since, .. }) if since.elapsed() < CLAIM_WAIT => return Ok(false),
        Some(Boot::Committing { .. }) => return Ok(false),
        Some(Boot::Backoff { tries, .. }) => *tries,
        _ => 0,
    };
    let done = |boot: &mut Option<Boot>| {
        let _ = s.store.remove(item.seq);
        *boot = None;
        Ok(false)
    };
    // 내 기기 그룹 시작(mobile-가입 ③ 덧 2): 이 기기·relay 에 아직 없을 때만 — relay 에 있는지는 group_info 답으로 본다.
    if task == "self_start" {
        if crate::mls_conn::load(m, &c.gid).is_some() {
            return done(boot);
        }
        let gid = crate::mls_conn::header_of(&c.gid);
        return rejoin_step(s, ws, m, boot, item.seq, &gid, true).await;
    }
    if task == "rejoin" {
        if tries > TASK_TRIES {
            // GroupInfo 답이 거듭 안 와 이 행을 그만둔다 — 알려 둔 상태도 걷는다(#1479).
            rejoin_state_clear(s, &c.gid).await.map_err(|_| ())?;
            return done(boot);
        }
        let gid = crate::mls_conn::header_of(&c.gid);
        return rejoin_step(s, ws, m, boot, item.seq, &gid, false).await;
    }
    let Some(mut g) = crate::mls_conn::load(m, &c.gid) else {
        return done(boot);
    };
    // 보낸 Commit 의 답을 기다리는 중이 아니다 — 남은 pending(꺼지기 전 것)은 버린다.
    if g.pending_commit().is_some() {
        crate::mls_conn::clear_pending(m, &c.gid);
        let Some(g2) = crate::mls_conn::load(m, &c.gid) else {
            return done(boot);
        };
        g = g2;
    }
    let change = match task {
        "add_device" => {
            if crate::mls_conn::leaf_of(&g, subject).is_some() || tries > TASK_TRIES {
                return done(boot);
            }
            if !send_text(
                ws,
                json!({"t": "key_packages.claim", "device_ids": [subject]}).to_string(),
            )
            .await
            {
                return Err(());
            }
            *boot = Some(Boot::Claiming {
                seq: item.seq,
                since: Instant::now(),
                add_only: true,
                tries,
            });
            return Ok(false);
        }
        "remove_device" => match crate::mls_conn::leaf_of(&g, subject) {
            Some(i) => {
                // #1517: 받는 쪽은 산 기기 잎의 Remove 를 멈춘다 — 만들기 전에 같은 규칙으로 본다.
                let gid = crate::mls_conn::header_of(&c.gid);
                if !duty_remove_ok(s, ws, boot, item.seq, &gid, &c.members, subject).await? {
                    return Ok(false);
                }
                crate::mls_conn::Change::Remove(vec![i])
            }
            None => return done(boot),
        },
        "self_update" => crate::mls_conn::Change::Update,
        _ => return done(boot),
    };
    let Some(msg_id) = new_msg_id(s) else {
        return Ok(false);
    };
    let Some(frame) = crate::mls_conn::pair_commit(m, &boot_head(s, to, &msg_id), &mut g, &change)
    else {
        tracing::warn!(task, "기기 단위 Commit 을 만들 수 없음 — 그만둠");
        return done(boot);
    };
    if !send_text(ws, frame).await {
        return Err(());
    }
    *boot = Some(Boot::Committing {
        seq: item.seq,
        msg_id,
        gid: c.gid,
    });
    Ok(false)
}

/// 무효 뒤 다시 낸 빼기·관리자 행을 봉인하기 전에 지금 그룹 상태로 다시 본다(§12-27 ⓒ d4c07549). 보내지 않을 것이면 행을
/// 지우고 `true`: 할 수 없게 됐으면(내가 관리자·멤버가 아님) 실패 길(Nack commit_void — 줄 키로), 이미 이뤄졌거나(빼려는 사람이
/// 없음·관리자 상태가 이미 그 값) 같은 대상의 더 나중 변경이 봉인됐으면 실패 아님(Final, seq 없음 — 코어가 기다림만 지움).
async fn requeued_change_check(
    s: &Shared,
    m: &Mls,
    item: &outbox::Item,
    gid: &str,
    op: &str,
    plain: &Value,
) -> bool {
    let asked = plain
        .pointer("/body/text")
        .and_then(Value::as_str)
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .unwrap_or(Value::Null);
    let (Some(orig), Some(full), true) = (
        asked.get("orig").and_then(Value::as_str),
        plain.get("subject").and_then(Value::as_str),
        asked.get("tries").is_some() && matches!(op, "remove" | "admin"),
    ) else {
        return false;
    };
    let st = crate::mls_conn::group_state(m, &dir_view(s), gid, server_of(&s.me_address));
    let latest = s.latest_change.lock().ok().and_then(|l| {
        l.get(&(gid.to_owned(), op.to_owned(), full.to_owned()))
            .cloned()
    });
    let i = match requeued_verdict(
        op,
        &asked,
        full,
        &s.me_address,
        st.as_ref(),
        latest.as_deref(),
        orig,
    ) {
        Requeued::Send => return false,
        Requeued::Skip => {
            tracing::info!(
                gid,
                op,
                "다시 낼 변경이 이미 됐거나 더 나중 변경이 있다 — 보내지 않음"
            );
            Inbound::GroupChangePending {
                change_id: orig.to_owned(),
                pending: crate::ChangePending::Final,
                seq: None,
            }
        }
        Requeued::Fail => {
            tracing::warn!(gid, op, "다시 낼 변경을 할 수 없게 됐다 — 실패");
            Inbound::Nack {
                msg_id: orig.to_owned(),
                reason: "commit_void".into(),
                until: None,
            }
        }
    };
    let _ = s.store.remove(item.seq);
    let _ = s.inbound.send(i).await;
    true
}

/// [`requeued_change_check`] 의 판정.
#[derive(Debug, PartialEq, Eq)]
enum Requeued {
    /// 그대로 할 수 있다 — 보낸다.
    Send,
    /// 이미 이뤄졌거나 같은 대상의 더 나중 변경이 있다 — 보내지 않음, 실패 아님.
    Skip,
    /// 할 수 없게 됐다(내가 관리자·멤버가 아님) — 실패.
    Fail,
}

/// 다시 낸 remove·admin 의 판정(§12-27 ⓒ). `full` = 대상 사람 주소, `st` = 지금 그룹 상태, `latest` = 같은 (그룹, op, 대상)의
/// 마지막으로 봉인한 변경 줄 키, `orig` = 이 변경의 줄 키. admin 의 목표값은 `asked.admin`.
fn requeued_verdict(
    op: &str,
    asked: &Value,
    full: &str,
    me: &str,
    st: Option<&crate::GroupState>,
    latest: Option<&str>,
    orig: &str,
) -> Requeued {
    let able = st
        .is_some_and(|st| st.members.iter().any(|a| a == me) && st.admins.iter().any(|a| a == me));
    if !able {
        return Requeued::Fail;
    }
    let done = latest.is_some_and(|l| l != orig)
        || st.is_some_and(|st| match op {
            "remove" => !st.members.iter().any(|a| a == full),
            _ => {
                asked.get("admin").and_then(Value::as_bool)
                    == Some(st.admins.iter().any(|a| a == full))
            }
        });
    if done {
        Requeued::Skip
    } else {
        Requeued::Send
    }
}

/// 무효가 된 내 사람 op Commit(create·add·remove·admin)을 같은 변경 행으로 다시 큐에(§12-21). create 의 subject 는 처음 멤버를 줄바꿈으로 이은 값.
/// 같은 사람 op 변경이 무효가 되어도 다시 내는 최대 횟수(§12-26 ⑤).
const VOID_MAX: u32 = 3;

fn requeue_change(
    s: &Shared,
    m: &Mls,
    gid: &str,
    op: &str,
    subject: Option<&str>,
    tries: u32,
    orig: &str,
) {
    match (op, subject) {
        ("add", Some(x)) => {
            tracing::info!(gid, "add Commit 무효 — 다시 냄");
            enqueue_group_row(
                s,
                m,
                gid,
                op,
                json!({"subject": x}),
                json!({"op": op, "subject": x, "tries": tries, "orig": orig}),
            );
        }
        // §12-27 ⓒ: 빼기·관리자도 다시 낸다 — 다시 봉인할 때 지금 상태로 다시 본다([`requeued_change_check`]). 관리자는
        // 뒤집기라 지금(무효 전과 같은 epoch)의 반대를 목표로 남긴다.
        ("remove", Some(x)) => {
            tracing::info!(gid, "remove Commit 무효 — 다시 냄");
            enqueue_group_row(
                s,
                m,
                gid,
                op,
                json!({"subject": x}),
                json!({"op": op, "subject": x, "tries": tries, "orig": orig}),
            );
        }
        ("admin", Some(x)) => {
            tracing::info!(gid, "admin Commit 무효 — 다시 냄");
            let target =
                !crate::mls_conn::group_state(m, &dir_view(s), gid, server_of(&s.me_address))
                    .is_some_and(|st| st.admins.iter().any(|a| a == x));
            enqueue_group_row(
                s,
                m,
                gid,
                op,
                json!({"subject": x}),
                json!({"op": op, "subject": x, "admin": target, "tries": tries, "orig": orig}),
            );
        }
        ("create", Some(x)) => {
            tracing::info!(gid, "create Commit 무효 — 다시 냄");
            let subjects: Vec<&str> = x.split('\n').collect();
            enqueue_group_row(
                s,
                m,
                gid,
                op,
                json!({"subjects": subjects}),
                json!({"op": op, "tries": tries, "orig": orig}),
            );
        }
        _ => {}
    }
}

/// relay-client 가 스스로 내는 group 변경 행(코어 group_change_out 과 같은 꼴, 연결 루프가 봉인).
fn enqueue_group_row(s: &Shared, m: &Mls, gid: &str, op: &str, headers: Value, asked: Value) {
    let Some(id) = new_msg_id(s) else {
        return;
    };
    let now = s.clock.now();
    let (Ok(created), Ok(expires)) = (
        now.to_rfc3339(),
        lodelai_effects::UnixMillis(now.0 + 30 * 86_400_000).to_rfc3339(),
    ) else {
        return;
    };
    let mut message = json!({
        "v": lodelai_protocol::PROTOCOL_MIN, "msg_id": id, "thread_id": id, "kind": "group",
        "from": {"address": s.me_address, "author": "human"},
        "to": {"address": format!("+{gid}@{}", server_of(&s.me_address))},
        "group_op": op,
        "base_seq": crate::mls_conn::group_seq_of(m, gid.as_bytes()),
        "body": {"enc": "plain", "text": asked.to_string()},
        "created_at": created,
        "expires_at": expires,
    });
    if let (Some(o), Some(h)) = (message.as_object_mut(), headers.as_object()) {
        for (k, v) in h {
            o.insert(k.clone(), v.clone());
        }
    }
    if let Err(e) = crate::outbox::enqueue(
        &s.store,
        &s.config.keys,
        s.clock.as_ref(),
        &crate::Outgoing::GroupChange { message },
    ) {
        tracing::warn!(error = %e, op, "그룹 행 큐 실패");
    }
    s.wake.notify_one();
}

/// 확정 뒤 그룹에 새로 든 기기 잎이 생겼고(`before` 에 없던 기기, 또는 external commit 으로 스스로 든 `joiner` — 옛 잎을 갈아
/// 끼운 같은 기기도), 그 기기가 아닌 `before` 의 잎 중 번호가 가장 작은 것이 이 기기인가.
fn first_old_leaf_saw_new(
    s: &Shared,
    m: &Mls,
    gid: &str,
    before: &[String],
    joiner: Option<&str>,
) -> bool {
    let Some(g) = crate::mls_conn::load(m, gid.as_bytes()) else {
        return false;
    };
    let after = crate::mls_conn::leaf_devices(&g);
    let me = s.config.keys.device_id();
    let me = me.as_str();
    // 폐기됐는데 아직 안 빠진 잎(#577 '지금 끊기' — 끊긴 옛 기기)은 다시 보낼 수 없다 — 그다음 잎이 맡는다.
    let dir = dir_view(s);
    let members = crate::mls_conn::group_conv(&dir, gid).members;
    let ctx = crate::mls_rules::RuleCtx {
        views: Default::default(),
        dir: &dir,
        members: &members,
        expect_sender: None,
        keep_as: None,
        push_opened: false,
        group: None,
    };
    let joined = joiner.is_some_and(|j| after.iter().any(|(_, d)| d == j));
    let fresh: Vec<&str> = after
        .iter()
        .map(|(_, d)| d.as_str())
        .filter(|d| !before.iter().any(|b| b == d))
        .chain(joiner)
        .collect();
    if !joined && fresh.is_empty() {
        return false;
    }
    // #836: 새로 든 기기와 같은 사용자의 옛 기기는 '지금 끊기'·기기 교체로 곧 사라질 수 있다(확정 직후 폐기되면 큐에 넣은 rename 이
    // 못 나간다) — 다른 사용자의 옛 잎이 맡는다. 그런 잎이 없으면(혼자 쓰는 그룹) 같은 사용자 기기가 맡는다.
    let fresh_users: Vec<&str> = fresh.iter().filter_map(|d| ctx.leaf_user(d)).collect();
    // #1201: 디렉터리에 산 기기로 없는 잎도 맡지 못한다 — 폐기 기록은 그 잎이 빠지면 디렉터리에서 같이 빠지므로, 쌓인 Commit 을
    // 늦게 따라잡는 기기는 그 옛 잎이 폐기됐는지 알 수 없다(모르는 기기로 보인다). 그 잎을 고르면 아무도 이름을 다시 보내지 않는다.
    let live = |d: &str| {
        use crate::mls_rules::Directory as _;
        members
            .iter()
            .any(|u| dir.devices(u).iter().any(|x| x.device_id == d))
    };
    let old_leaf = |d: &str| before.iter().any(|b| b == d) && Some(d) != joiner && live(d);
    let pick = after
        .iter()
        .find(|(_, d)| old_leaf(d) && !ctx.leaf_user(d).is_some_and(|u| fresh_users.contains(&u)))
        .or_else(|| after.iter().find(|(_, d)| old_leaf(d)));
    pick.is_some_and(|(_, d)| d == me)
}

/// 지금 이름으로 `rename` 행을 큐에 넣는다(코어 group_change_out 과 같은 꼴, 연결 루프가 봉인). 빈 `history` 를 실어 **이름을
/// 모르는 기기만** 받게 한다(#1140) — 쌓인 것을 따라잡는 중에 넣은 행은 뒤따르는 rename 을 반영하기 전의 이름이라, 그대로
/// 나가면 그 사이 누가 바꾼 이름을 되돌린다. 받는 쪽은 `meta.history` 가 있는 rename 을 이름이 빌 때만 받는다(group_app_in).
fn resend_name(s: &Shared, m: &Mls, gid: &str) {
    resend_name_with(s, m, gid, Some(json!({})));
}

/// [`resend_name`] + §7-47 `history`{subject, hidden}(내가 낸 add 확정 뒤 — 평문 머리 `meta.history` 로 실린다).
fn resend_name_with(s: &Shared, m: &Mls, gid: &str, history: Option<Value>) {
    let Some(name) = openmls_traits::OpenMlsProvider::storage(&m.provider)
        .group_meta(gid.as_bytes())
        .ok()
        .flatten()
        .map(|(n, _, _)| n)
        .filter(|n| !n.is_empty())
    else {
        return;
    };
    enqueue_group_row(
        s,
        m,
        gid,
        "rename",
        json!({}),
        match history {
            Some(h) => json!({"op": "rename", "name": name, "history": h}),
            None => json!({"op": "rename", "name": name}),
        },
    );
}

/// MLS 그룹의 app op(내가 보낸 것의 ack 포함): `rename` 은 평문 머리 `meta.name` 으로 이름을 바꾸고(같으면 줄 없음, §12-23),
/// `leave` 는 그 사람을 화면 상태에서 뺀다 — 잎은 남은 기기의 leave Commit 으로 빠진다(§12-13 ②). 나간 사람이 나면 그룹을 지운다.
async fn group_app_in(
    s: &Shared,
    m: &Mls,
    message: &Value,
    text: &str,
    group_seq: Option<u64>,
) -> Result<(), End> {
    let Some(gid) = crate::group_io::group_context(message) else {
        return Ok(());
    };
    let op = message
        .get("group_op")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let actor = message
        .pointer("/from/address")
        .and_then(Value::as_str)
        .map(|a| a.split_once('/').map_or(a, |(p, _)| p).to_owned())
        .unwrap_or_default();
    let seq = group_seq.unwrap_or_else(|| crate::mls_conn::group_seq_of(m, gid.as_bytes()));
    // 이름 바꾸기·내 나가기는 Commit 이 아니라 app 이라 commit_final 이 없다 — relay 가 받은 것(ack)이 확정이다(§12-27 ⓒ). 그 줄
    // 키(이 msg_id)에 seq 를 실어 GroupUpdate 보다 먼저. 내 다른 기기가 보낸 것이면 코어가 모르는 키라 그냥 지나간다.
    if actor == s.me_address && matches!(op.as_str(), "rename" | "leave") {
        if let Some(change_id) = message.get("msg_id").and_then(Value::as_str) {
            emit(
                s,
                Inbound::GroupChangePending {
                    change_id: change_id.to_owned(),
                    pending: crate::ChangePending::Final,
                    seq: Some(seq),
                },
            )
            .await?;
        }
    }
    match op.as_str() {
        "rename" => {
            let head = text
                .split_once('\n')
                .and_then(|(h, _)| serde_json::from_str::<Value>(h).ok());
            let name = head
                .as_ref()
                .and_then(|h| {
                    h.pointer("/meta/name")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .map(|n| n.trim().to_owned())
                .filter(|n| (1..=crate::groups::NAME_MAX_CHARS).contains(&n.chars().count()));
            let st = openmls_traits::OpenMlsProvider::storage(&m.provider);
            let (local, _, joined_seq) = st
                .group_meta(gid.as_bytes())
                .ok()
                .flatten()
                .unwrap_or_default();
            // §7-47: add 를 낸 기기가 이름 다시 보내기에 얹은 history — 나(사람)에 대한 것이고 든 뒤 처음 온 것만(다른 멤버가 다른
            // 값으로 줄을 껐다 켰다 못 하게). 이름 문제와 따로 읽는다.
            let history = head.as_ref().and_then(|h| h.pointer("/meta/history"));
            let mut learned = false;
            if let Some(hidden) = history
                .filter(|h| {
                    h.get("subject")
                        .and_then(Value::as_str)
                        .map(|a| a.split_once('/').map_or(a, |(p, _)| p))
                        == Some(s.me_address.as_str())
                })
                .and_then(|h| h.get("hidden"))
                .and_then(Value::as_bool)
            {
                let key = crate::mls_conn::history_key(&gid, joined_seq);
                if st.flag_at(&key).ok().flatten().is_none() {
                    learned = st.put_flag_value(&key, i64::from(hidden)).is_ok();
                }
            }
            // history 를 실은 rename 은 이름을 모를 때만 받는다(덧 2 조건 2) — 그 사이 누가 바꾼 이름을 낡은 값으로 되돌리지 않게.
            let name = name.filter(|_| history.is_none() || local.is_empty());
            let renamed = match name {
                Some(name) => {
                    let _ = st.set_group_meta(gid.as_bytes(), Some(&name), group_seq, None);
                    local != name
                }
                None => {
                    if history.is_none() {
                        tracing::warn!("그룹 이름이 틀림 — 무시");
                        return Ok(());
                    }
                    if let Some(q) = group_seq {
                        let _ = st.set_group_meta(gid.as_bytes(), None, Some(q), None);
                    }
                    false
                }
            };
            if renamed || learned {
                emit_group_update(s, m, &gid, seq, op, actor, None).await?;
            }
        }
        "leave" => {
            let subject = message
                .get("subject")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| actor.clone());
            if let Some(q) = group_seq {
                crate::mls_conn::note_group_seq(m, gid.as_bytes(), q, false);
            }
            emit_group_update(s, m, &gid, seq, op, actor, Some(subject.clone())).await?;
            if subject == s.me_address {
                crate::mls_conn::drop_group(m, gid.as_bytes());
            }
        }
        other => tracing::warn!(op = other, "모르는 그룹 app op — 무시"),
    }
    Ok(())
}

/// 확정된 group 변경을 코어에 `GroupUpdate` 로(묶음 16 API 그대로, 상태는 MLS 에서).
async fn emit_group_update(
    s: &Shared,
    m: &Mls,
    gid: &str,
    seq: u64,
    op: String,
    actor: String,
    subject: Option<String>,
) -> Result<(), End> {
    let dir = dir_view(s);
    let server = s
        .me_address
        .split_once('@')
        .map_or("", |(_, x)| x)
        .to_owned();
    // 남은 기기가 낸 leave Commit(§12-13 ②)은 나간 사람의 leave(app) 때 이미 줄을 냈다 — 확정 때는 줄 없이 상태만(`update`,
    // §12-25 ⓐ: 잎이 빠져 유효 관리자가 이때 바뀐다).
    let (op, subject) = if op == "leave" && subject.as_deref().is_some_and(|x| x != actor) {
        ("update".to_owned(), None)
    } else {
        (op, subject)
    };
    let Some(mut state) = crate::mls_conn::group_state(m, &dir, gid, &server) else {
        return Ok(());
    };
    // 사람이 빠지는 op: leave(app)는 잎이 아직 있고, 빠진 기기는 확정 뒤 그룹이 없다 — 화면 상태에서 그 사람을 뺀다.
    if matches!(op.as_str(), "leave" | "remove" | "org_left") {
        if let Some(x) = subject.as_deref() {
            state.members.retain(|a| a != x);
            state.admins.retain(|a| a != x);
        }
    }
    // 내 create 의 확정용 헤더는 처음 멤버를 이어 둔 값 — 화면에는 subject 없음(16 그대로).
    let subject = if op == "create" { None } else { subject };
    // 16 의 꼴 그대로: leave 는 subject 없음(나간 사람 = actor), org_left 는 보낸 사람 없음(서버 사실).
    let (actor, subject) = match op.as_str() {
        "leave" => (subject.unwrap_or(actor), None),
        "org_left" => (String::new(), subject),
        _ => (actor, subject),
    };
    emit(
        s,
        Inbound::GroupUpdate {
            gid: gid.to_owned(),
            seq,
            op,
            actor,
            subject,
            state,
        },
    )
    .await
}

/// 다시 들기(내 external commit)를 기다리는 그룹에 온 결과를 가른다.
#[derive(Debug, PartialEq, Eq)]
enum RejoinResult {
    /// 기다림 없음·앞 epoch 의 결과(부하로 늦게 닿은 남의 확정 등) — 기다림을 그대로 둔다. 지우면 정작 내 확정이 왔을 때 그룹
    /// 상태를 알리지 않고 지나갔다(#645).
    Keep,
    /// 기다리던 내 Commit 의 결과 — 꺼냈다.
    Mine,
    /// 같은·높은 epoch 의 다른 Commit 이 확정됐다 — 내 것은 확정될 수 없다(무효를 끊긴 채 놓쳤을 수 있음). 기다림을 지웠다 — 다시
    /// 든다(#645 설계 리뷰 🟡, 남겨 두면 enqueue_rejoin 이 늘 물러서 그 그룹에 영영 못 든다).
    Superseded((u64, [u8; 32])),
}

fn take_rejoin(
    r: &mut std::collections::HashMap<String, (u64, [u8; 32])>,
    gid: &str,
    epoch: u64,
    hash: &[u8; 32],
    final_: bool,
) -> RejoinResult {
    match r.get(gid) {
        Some(&(e, h)) if (e, h) == (epoch, *hash) => {
            r.remove(gid);
            RejoinResult::Mine
        }
        // 남의 Commit 의 무효는 내 것을 막지 않는다 — 확정일 때만.
        Some(&(e, h)) if final_ && epoch >= e => {
            r.remove(gid);
            RejoinResult::Superseded((e, h))
        }
        _ => RejoinResult::Keep,
    }
}

/// `commit_final`·`commit_void`(§4-7·§12-14·§12-16): 내 Commit 이면 merge_pending_commit·clear, 남의 것이면 같은 해시로 쥔 것을
/// merge·버림. 확정이면 화면 seq 를 남기고 GroupUpdate.
async fn group_result(s: &Shared, m: &Mls, frame: &Value) -> Result<(), End> {
    let final_ = frame.get("t").and_then(Value::as_str) == Some("commit_final");
    let (Some(gid), Some(epoch), Some(hash)) = (
        frame.get("group").and_then(Value::as_str),
        frame.get("epoch").and_then(Value::as_u64),
        frame
            .get("commit_hash")
            .and_then(Value::as_str)
            .and_then(|h| lodelai_crypto::encoding::decode_array::<32>(h, "commit_hash").ok()),
    ) else {
        return Ok(());
    };
    let group_seq = frame.get("group_seq").and_then(Value::as_u64);
    // 내 external commit(다시 들어가기)의 결과: 확정이면 상태 갱신, 무효면 버리고 다시 들어간다(보낼 때 이미 merge 함).
    let rejoined = s.rejoining.lock().map_or(RejoinResult::Keep, |mut r| {
        take_rejoin(&mut r, gid, epoch, &hash, final_)
    });
    let failed = s
        .failed_commits
        .lock()
        .ok()
        .and_then(|mut f| f.remove(&(gid.to_owned(), epoch, hash)));
    if let Some(committer) = failed {
        let st = m.provider.storage();
        if final_ {
            tracing::warn!(gid, "처리하지 못한 Commit 이 확정됨 — 다시 들어감");
            let _ = st.clear_broken_voids(gid.as_bytes());
            enqueue_rejoin(s, m, gid);
            return Ok(());
        }
        // #819: 무효로 끝나도 내 상태가 깨졌을 수 있다 — 깨진 채 붙어 있으면 그 그룹의 Commit 마다 같은 fail 로 무효가 되풀이된다.
        // 낸 기기가 깨졌을 수도 있으니 한 번에 들지 않는다.
        let (n, committers) = st
            .note_broken_void(gid.as_bytes(), &committer)
            .unwrap_or((0, 0));
        if void_rejoin(n, committers) {
            tracing::warn!(
                gid,
                n,
                committers,
                "처리하지 못한 Commit 이 거듭 무효 — 내 상태가 깨졌다고 보고 다시 들어감"
            );
            let _ = st.clear_broken_voids(gid.as_bytes());
            enqueue_rejoin(s, m, gid);
        }
    }
    if let RejoinResult::Superseded((e, h)) = rejoined {
        tracing::info!(
            gid,
            "다른 Commit 이 끝나 내 다시 들기는 확정될 수 없음 — 다시 듦"
        );
        let _ = crate::mls_conn::take_commit_meta(m, gid.as_bytes(), e, &h);
        crate::mls_conn::drop_group(m, gid.as_bytes());
        wake_stale(s);
        enqueue_rejoin(s, m, gid);
        return Ok(());
    }
    if rejoined == RejoinResult::Mine {
        let _ = crate::mls_conn::take_commit_meta(m, gid.as_bytes(), epoch, &hash);
        wake_stale(s);
        if final_ {
            let seq = crate::mls_conn::group_seq_of(m, gid.as_bytes());
            emit_group_update(s, m, gid, seq, "update".into(), s.me_address.clone(), None).await?;
            remove_revoked_leaves(s, m, gid);
            return on_rejoined(s, m, gid.as_bytes()).await;
        }
        crate::mls_conn::drop_group(m, gid.as_bytes());
        enqueue_rejoin(s, m, gid);
        return Ok(());
    }
    // 이 기기를 멈추게 한 Commit 의 결과(§12-19): 확정이면 다시 볼 seq 를 채우고(디렉터리가 바뀌면 같은 길로), 무효면 그 변경은
    // 없던 일이라 epoch N 그대로 연다.
    if openmls_traits::OpenMlsProvider::storage(&m.provider)
        .is_stalled_by(gid.as_bytes(), epoch, &hash)
        .unwrap_or(false)
    {
        let st = openmls_traits::OpenMlsProvider::storage(&m.provider);
        if final_ {
            let seq = group_seq.unwrap_or_else(|| crate::mls_conn::group_seq_of(m, gid.as_bytes()));
            let _ = st.stalled_final(gid.as_bytes(), epoch, &hash, seq);
        } else {
            let _ = st.drop_stalled(gid.as_bytes());
            let _ = st.clear_state(gid.as_bytes());
            let _ = crate::mls::discard(&m.provider, gid.as_bytes(), epoch);
            let lost_since = st.take_lost(gid.as_bytes()).ok().flatten();
            if let Ok(Some(conversation)) = st.conv(gid.as_bytes()) {
                emit(
                    s,
                    Inbound::ConversationSync {
                        conversation,
                        state: None,
                        lost_since,
                    },
                )
                .await?;
            }
        }
        return Ok(());
    }
    // 받은 external commit 의 든 기기 — 확정·무효 어느 쪽이든 결과가 왔으면 지운다(설계 리뷰 🟡).
    let joiner = s
        .external_joiners
        .lock()
        .ok()
        .and_then(|mut x| x.remove(&(gid.to_owned(), epoch, hash)));
    let Some(mut g) = crate::mls_conn::load(m, gid.as_bytes()) else {
        // #599: 다시 들 그룹(로컬 상태 없음)의 확정 전 Commit 이 끝났다 — relay 가 mls_rejoin 표시 기기에도 결과를 보낸다.
        // stale_epoch 로 물러선 external commit 을 곧바로 다시 낸다(횟수는 그대로).
        wake_stale(s);
        return Ok(());
    };
    // 지난 epoch 의 결과(접속 때 relay 가 마지막 결과를 다시 보냄 — §12-14 ②)는 이미 처리했다. 지금 쥔 pending 을 '다른 Commit
    // 확정'으로 잘못 버리지 않게 지금 epoch 의 결과만 본다(앞선 epoch 면 쌓인 것에서 group_seq 붙은 Commit 이 온다).
    if epoch != g.epoch().as_u64() {
        // #599: 옛 로컬 그룹이 남은 다시 들 기기도 결과를 받으면 물러선 다시 들기를 깨운다(위 None 갈래와 같은 까닭).
        wake_stale(s);
        return Ok(());
    }
    // 이 Commit 전의 잎 기기 — 확정 뒤 새로 생긴 잎이 있으면 이름을 다시 보낼지 본다(#577).
    let leaves_before: Vec<String> = crate::mls_conn::leaf_devices(&g)
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    // relay 의 확정 전 Commit 이 끝났다 — stale_epoch 로 물러선 행을 곧바로 다시 낸다.
    wake_stale(s);
    let own = g.pending_commit().is_some();
    let mine = own
        .then(|| {
            openmls_traits::OpenMlsProvider::storage(&m.provider)
                .own_commit_meta(gid.as_bytes(), epoch, &s.me_address)
                .ok()
                .flatten()
        })
        .flatten();
    // 확정된 것이 쥔 남의 Commit 인가(내 것과 같은 epoch 로 겹쳐 relay 가 그쪽을 받았다) — 해시로 가른다. 내 다른 기기의 것도
    // 같은 actor 라 meta 로는 못 가른다.
    let held = openmls_traits::OpenMlsProvider::storage(&m.provider)
        .pending(gid.as_bytes(), epoch, &hash)
        .ok()
        .flatten()
        .is_some();
    let meta = crate::mls_conn::take_commit_meta(m, gid.as_bytes(), epoch, &hash);
    // 이 epoch 에 낸 내 사람 op 변경의 줄 키(§12-27 ⓒ) — 확정이면 final, 아니면 retry 로 코어에.
    let change = own
        .then(|| {
            openmls_traits::OpenMlsProvider::storage(&m.provider)
                .take_change(gid.as_bytes(), epoch)
                .ok()
                .flatten()
        })
        .flatten();
    let mut mine_merged = false;
    let merged = if own {
        if final_ && !held && meta.is_some() {
            mine_merged = crate::mls_conn::merge(m, gid.as_bytes());
            mine_merged
        } else {
            // 세 번째 무효는 아래 Nack(commit_void) 이 줄을 맡는다 — 그 전엔 '접속하면 반영돼요'(retry).
            let last = s
                .commit_tries
                .lock()
                .ok()
                .and_then(|t| t.get(&(gid.to_owned(), epoch)).map(|(n, _)| *n))
                .is_some_and(|n| n + 1 >= VOID_MAX);
            if let (Some(change_id), false) = (change.clone(), last) {
                emit(
                    s,
                    Inbound::GroupChangePending {
                        change_id,
                        pending: crate::ChangePending::Retry,
                        seq: None,
                    },
                )
                .await?;
            }
            // 무효이거나 다른 Commit 이 확정됐다 — 내 것을 버리고(행은 이미 ack 로 빠짐) 쌓인 것을 기다린다. 사람 op
            // (create·add)는 같은 변경을 다시 큐에 넣어 다음 epoch 로 낸다(§12-21, 사람 확인 없음). duty 는 relay 가 다시 준다.
            crate::mls_conn::clear_pending(m, gid.as_bytes());
            let tried = s
                .commit_tries
                .lock()
                .ok()
                .and_then(|mut t| t.remove(&(gid.to_owned(), epoch)));
            // 내 Commit 행이 아직 응답 전(맨 앞에 봉인된 채)이면 다시 넣지 않는다 — 그 행은 곧 올 stale_epoch nack 으로 다음
            // epoch 에 다시 나간다(넣으면 같은 변경이 둘).
            // 대상별 차례(hosted 11-04 C)라 맨 앞이 아닐 수 있다 — 큐 전체에서 찾는다.
            let unanswered = s.store.items().unwrap_or_default().iter().any(|i| {
                crate::mls_conn::frame_commit_hash(&i.frame).is_some()
                    && head_plain(s, i.seq)
                        .and_then(|(p, _)| crate::group_io::group_context(&p))
                        .is_some_and(|g| g == gid)
            });
            if let (Some((op, subject)), false) = (&mine, unanswered) {
                let (tries, orig) = tried.unwrap_or_default();
                if tries + 1 >= VOID_MAX {
                    // 같은 변경이 3번 무효 — 멈추고 처음 행을 실패로(공모 fail·망가진 KeyPackage 로 KP 를 끝없이 태우지 않게).
                    tracing::warn!(gid, op, "같은 변경이 {VOID_MAX}번 무효 — 멈춤");
                    if op == "create" {
                        crate::mls_conn::drop_group(m, gid.as_bytes());
                    }
                    if !orig.is_empty() {
                        emit(
                            s,
                            Inbound::Nack {
                                msg_id: orig,
                                reason: "commit_void".into(),
                                until: None,
                            },
                        )
                        .await?;
                    }
                } else {
                    requeue_change(s, m, gid, op, subject.as_deref(), tries + 1, &orig);
                }
            }
            // 쥔 남의 Commit 이 확정됐다 — 내 것을 버린 그룹에서 merge(안 하면 이 epoch 에 멈춘다).
            match (final_ && held)
                .then(|| crate::mls_conn::load(m, gid.as_bytes()))
                .flatten()
            {
                Some(mut g) => {
                    crate::mls::finalize(&m.provider, &mut g, epoch, &hash).unwrap_or(false)
                }
                None => false,
            }
        }
    } else if final_ {
        crate::mls::finalize(&m.provider, &mut g, epoch, &hash).unwrap_or(false)
    } else {
        let _ = crate::mls::discard(&m.provider, gid.as_bytes(), epoch);
        false
    };
    m.provider.scrub();
    if merged {
        if let Some(seq) = group_seq {
            crate::mls_conn::note_group_seq(m, gid.as_bytes(), seq, false);
        }
        // 이 Commit 으로 든 잎이 그새 폐기된 기기면 스스로 뺀다(B18 — relay 일감이 없을 수 있다).
        remove_new_revoked_leaves(s, m, gid, &leaves_before);
        if let Some((op, actor, subject)) = meta {
            let seq = group_seq.unwrap_or_else(|| crate::mls_conn::group_seq_of(m, gid.as_bytes()));
            // 확정 — 같은 줄 키에 seq 를 실어 GroupUpdate 보다 먼저(코어가 기다린 줄에 seq 를 채워 같은 줄을 두 번 넣지 않게).
            if let (true, Some(change_id)) = (mine_merged, change) {
                emit(
                    s,
                    Inbound::GroupChangePending {
                        change_id,
                        pending: crate::ChangePending::Final,
                        seq: Some(seq),
                    },
                )
                .await?;
            }
            let named = matches!(op.as_str(), "create" | "add");
            let added = mine_merged && named;
            if mine_merged && s.self_updates.lock().is_ok_and(|mut u| u.remove(&hash)) {
                let _ = m
                    .provider
                    .storage()
                    .update_reset(gid.as_bytes(), Some(s.clock.now().0));
            }
            // Add Commit 을 낸 기기가 확정 뒤 지금 이름을 다시 보낸다 — 새 멤버는 이것으로 이름을 안다(§12-23). 밖에 알리기
            // **전에** 큐에 넣는다: GroupUpdate 를 보고 곧바로 낸 add 가 이 rename 보다 앞에 서면 rename 이 그 add 확정 뒤로
            // 밀려, 다른 멤버 화면에서 이름이 그동안 '?' 로 남는다(#838).
            if added {
                // §7-47: 내가 낸 add 면 그 대상의 history 를 같은 rename 에 얹는다(add 하나에 rename 하나, 덧 2 조건 1).
                let history = subject.as_deref().filter(|_| op == "add").and_then(|x| {
                    let h = m
                        .provider
                        .storage()
                        .take_flag_value(&crate::mls_conn::add_history_key(gid, x))
                        .ok()
                        .flatten()?;
                    Some(json!({"subject": x, "hidden": h != 0}))
                });
                resend_name_with(s, m, gid, history);
            }
            emit_group_update(s, m, gid, seq, op, actor, subject).await?;
            // 내가 낸 duty `add_device`(op update)로 잎이 새로 생겼으면 나도 다시 보낸다(#846 실기 — 아래 고른 기기가 다른
            // 사용자 것이라 꺼져 있으면 새 기기가 이름을 영영 모른다). 고른 기기가 따로 있어도 같은 이름은 줄을 만들지 않는다.
            let grew_by_me = mine_merged
                && crate::mls_conn::load(m, gid.as_bytes()).is_some_and(|g| {
                    crate::mls_conn::leaf_devices(&g)
                        .iter()
                        .any(|(_, d)| !leaves_before.contains(d))
                });
            if !added
                && !named
                && (grew_by_me
                    || first_old_leaf_saw_new(s, m, gid, &leaves_before, joiner.as_deref()))
            {
                // 그 밖의 Commit(내 다른 기기 duty Add·새 기기의 external commit)으로 잎이 새로 생겼다 — 이름은 MLS 안 rename
                // 글에만 있어 새 기기는 모른다(#577 실기 확인: 사이드바 '?'). 그 전부터 있던 잎 중 번호가 가장 작은 기기 하나가
                // 다시 보낸다(한 번만 — 같은 이름은 다른 멤버에게 줄을 만들지 않는다).
                resend_name(s, m, gid);
            }
        }
        crate::mls_conn::drop_if_removed(m, gid.as_bytes());
    }
    Ok(())
}

/// 받은 group Commit(kind group, wire commit — §4-7). 그룹이 없으면 welcome 으로 들어가고, 있으면 쥐고 commit_ack(group_seq 가
/// 붙었으면 이미 확정 — 바로 merge, §12-14 ①). 처리 실패면 commit_fail. ack 할 것이면 `true`(멈춘 그룹에 온 것은 `false`).
async fn group_commit_in(
    s: &Shared,
    m: &Mls,
    message: &Value,
    group_seq: Option<u64>,
) -> Result<bool, End> {
    let header = |k: &str| message.get(k).and_then(Value::as_str).map(str::to_owned);
    let (Some(gid), Some(epoch)) = (
        header("mls_group"),
        message.get("epoch").and_then(Value::as_u64),
    ) else {
        return Ok(true);
    };
    if group_seq.is_some() {
        // 이미 확정된 Commit — 그 epoch 의 relay pending 은 끝났다.
        wake_stale(s);
    }
    let op = header("group_op").unwrap_or_default();
    let actor = message
        .pointer("/from/address")
        .and_then(Value::as_str)
        .map(|a| a.split_once('/').map_or(a, |(p, _)| p).to_owned())
        .unwrap_or_default();
    let subject = header("subject");
    // MLS 일은 동기로 끝내고(RuleCtx 를 .await 너머로 쥐지 않음) 결과만 들고 나온다.
    let mut ack = true;
    let emit_seq = group_commit_sync(
        s,
        m,
        message,
        &gid,
        epoch,
        group_seq,
        &op,
        &actor,
        subject.as_deref(),
        &mut ack,
    );
    if let Some(seq) = emit_seq {
        emit_group_update(s, m, &gid, seq, op, actor, subject).await?;
        crate::mls_conn::drop_if_removed(m, gid.as_bytes());
    }
    Ok(ack)
}

/// Handshake 의 [`crate::mls_conn::Handled::RetryDir`] 열쇠와 같은 꼴(`mls:` + `mls_group` 헤더) — 수를 되돌릴 때.
fn handshake_key(message: &Value) -> Option<String> {
    message
        .get("mls_group")
        .and_then(Value::as_str)
        .map(|g| format!("mls:{g}"))
}

/// 그룹 하나에서 디렉터리를 당겨 올 사이(ms) (#725).
const DIR_PULL_GAP_MS: i64 = 10_000;

/// #725: 그룹 `gid` 의 Commit 이 디렉터리 때문에 다시(Retry, `no_chain`·`device_unknown`)가 됐다 — 그 그룹에서 두 번째부터
/// (앞 Commit 이 무효가 된 뒤 다시 온 것)이고 그 그룹에서 마지막으로 당긴 지 [`DIR_PULL_GAP_MS`] 가 지났으면 참(당긴 때를 적는다).
/// Retry 가 아닌 처리를 하면 부르는 쪽이 수를 0 으로 되돌린다.
fn retry_pull(
    pulls: &mut std::collections::HashMap<String, (u32, i64)>,
    gid: &str,
    now_ms: i64,
) -> bool {
    let e = pulls.entry(gid.to_owned()).or_insert((0, i64::MIN));
    e.0 = e.0.saturating_add(1);
    if e.0 >= 2 && now_ms.saturating_sub(e.1) >= DIR_PULL_GAP_MS {
        e.1 = now_ms;
        true
    } else {
        false
    }
}

/// [`group_commit_in`] 의 동기 몫. 화면에 GroupUpdate 를 낼 seq(들어감·바로 확정)면 `Some`.
#[allow(clippy::too_many_arguments)]
fn group_commit_sync(
    s: &Shared,
    m: &Mls,
    message: &Value,
    gid: &str,
    epoch: u64,
    group_seq: Option<u64>,
    op: &str,
    actor: &str,
    subject: Option<&str>,
    ack: &mut bool,
) -> Option<u64> {
    let dir = dir_view(s);
    let body = message.get("body").cloned().unwrap_or(Value::Null);
    let decode = |f: &str| {
        body.get(f)
            .and_then(|v| v.get("data"))
            .and_then(Value::as_str)
            .and_then(|d| lodelai_crypto::encoding::decode(d, "mls").ok())
    };
    let ctx_members = crate::mls_conn::group_conv(&dir, gid).members;
    let rule_subject = subject.map(user_part);
    let rule_subjects: Vec<String> = message
        .get("subjects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(user_part)
        .collect();
    let ctx = crate::mls_rules::RuleCtx {
        views: Default::default(),
        dir: &dir,
        members: &ctx_members,
        expect_sender: message.pointer("/from/device_id").and_then(Value::as_str),
        keep_as: None,
        push_opened: false,
        group: Some(crate::mls_rules::GroupRule {
            op,
            subject: rule_subject.as_deref(),
            subjects: &rule_subjects,
        }),
    };
    let Some(mut g) = crate::mls_conn::load(m, gid.as_bytes()) else {
        // 새 잎 — Welcome 으로(그룹은 commit_final 뒤에만 새 잎에 온다 — 이미 확정).
        let w = decode("welcome")?;
        let joined = crate::mls::join_welcome(
            &m.provider,
            &w,
            crate::mls::Kind::Group,
            gid.as_bytes(),
            &ctx,
        );
        m.provider.scrub();
        return match joined {
            Ok(_) => {
                tracing::info!(
                    device = s.config.keys.device_id().as_str(),
                    gid = %gid8(gid.as_bytes()),
                    "그룹 Welcome 으로 들어감"
                );
                let seq = group_seq.unwrap_or(0);
                crate::mls_conn::note_group_seq(m, gid.as_bytes(), seq, true);
                crate::mls_conn::remember_conv(
                    m,
                    gid.as_bytes(),
                    &crate::mls_conn::group_conversation(gid.as_bytes(), server_of(&s.me_address)),
                );
                remove_revoked_leaves(s, m, gid);
                Some(seq)
            }
            // 디렉터리가 늦거나 트리에 끊긴 잎·규칙 밖 잎이 남았다 — 그룹 Welcome 은 다시 받아 보지 않으므로(확정된 것만 온다)
            // 버리지 않고 다시 들기로 넘긴다(#1479). 다시 들기는 그때의 GroupInfo·디렉터리로 같은 판정을 하고, 안 되면 물러서며
            // 다시 묻는다. 버리는 것은 형식·해독·MLS 오류뿐.
            Err(crate::mls::Error::Retry(why) | crate::mls::Error::Stalled(why)) => {
                tracing::warn!(
                    why,
                    device = s.config.keys.device_id().as_str(),
                    gid = %gid8(gid.as_bytes()),
                    "그룹 Welcome 을 아직 못 엶 — 다시 들어감"
                );
                enqueue_rejoin(s, m, gid);
                None
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    device = s.config.keys.device_id().as_str(),
                    gid = %gid8(gid.as_bytes()),
                    "그룹 Welcome 으로 들어가지 않음"
                );
                None
            }
        };
    };
    let bytes = decode("payload")?;
    let hash = crate::mls::commit_hash(&bytes);
    // 이 Commit 전의 잎 기기 — 바로 merge 하는 갈래(이미 확정된 것)에서 새로 든 폐기 잎을 빼려고(B18).
    let leaves_before: Vec<String> = crate::mls_conn::leaf_devices(&g)
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    let r = crate::mls::receive(
        &m.provider,
        &mut g,
        crate::mls::Kind::Group,
        &bytes,
        now_secs(s),
        &ctx,
    );
    m.provider.scrub();
    let vote = |t: &str| {
        json!({"t": t, "group": gid, "epoch": epoch, "commit_hash": lodelai_crypto::encoding::encode(&hash)}).to_string()
    };
    let push = |f: String| {
        if let Ok(mut v) = s.out_frames.lock() {
            v.push(f);
        }
    };
    // #725: 디렉터리 때문의 Retry 가 아니면 그 그룹의 Retry 수를 0 으로(디렉터리가 따라잡았다).
    if !matches!(r, Err(crate::mls::Error::Retry(_))) {
        if let Ok(mut p) = s.dir_pulls.lock() {
            if let Some(e) = p.get_mut(gid) {
                e.0 = 0;
            }
        }
    }
    match r {
        Ok(crate::mls::Received::Staged { joiner, .. }) => {
            let _ = m.provider.storage().clear_broken_voids(gid.as_bytes());
            if let (Some(j), Ok(mut x)) = (joiner, s.external_joiners.lock()) {
                x.insert((gid.to_owned(), epoch, hash), j);
            }
            let _ = crate::mls_conn::put_commit_meta(
                m,
                gid.as_bytes(),
                epoch,
                &hash,
                op,
                actor,
                subject,
            );
            let Some(seq) = group_seq else {
                if !s.config.hold_commit_ack {
                    push(vote("commit_ack"));
                }
                return None;
            };
            // 이미 확정된 것(쌓인 것에서 처음 받음) — 바로 merge.
            let merged = crate::mls::finalize(&m.provider, &mut g, epoch, &hash).unwrap_or(false);
            m.provider.scrub();
            let _ = crate::mls_conn::take_commit_meta(m, gid.as_bytes(), epoch, &hash);
            // 결과(commit_final)를 따로 받지 않는 길이다 — 든 기기 기록은 여기서 꺼낸다.
            let joiner = s
                .external_joiners
                .lock()
                .ok()
                .and_then(|mut x| x.remove(&(gid.to_owned(), epoch, hash)));
            merged.then(|| {
                crate::mls_conn::note_group_seq(m, gid.as_bytes(), seq, false);
                remove_new_revoked_leaves(s, m, gid, &leaves_before);
                // #1140: 확정될 때 꺼져 있던 옛 잎도 같은 규칙으로 이름을 다시 보낸다 — 새 기기가 들 때 다른 멤버 기기가 다
                // 꺼져 있었으면 commit_final 을 받은 기기가 없어, 여기서 안 보내면 새 기기는 이름을 영영 모른다.
                if !matches!(op, "create" | "add")
                    && first_old_leaf_saw_new(s, m, gid, &leaves_before, joiner.as_deref())
                {
                    resend_name(s, m, gid);
                }
                seq
            })
        }
        Ok(_) => None,
        Err(crate::mls::Error::Retry(why)) => {
            tracing::info!(why, "그룹 Commit — 디렉터리 갱신 뒤 다시");
            // #725: 같은 그룹에서 또 Retry 면(앞 Commit 이 무효가 되어 다시 온 것) 디렉터리 갱신 하나를 놓쳤을 수 있다 — relay
            // 결함(#702)이 다시 생겨도 스스로 풀리게 directory.list 를 당긴다(그룹당 10초에 한 번).
            let pull = s
                .dir_pulls
                .lock()
                .is_ok_and(|mut p| retry_pull(&mut p, gid, s.clock.now().0));
            if pull {
                tracing::info!(why, "디렉터리를 당겨 온다(#725)");
                push(json!({"t": "directory.list"}).to_string());
            }
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "그룹 Commit 처리 실패 — commit_fail");
            match e {
                // 멈춘 동안 온 것은 ack 하지 않는다 — 풀린 뒤 다시 접속하면 relay 가 다시 준다(§12-19).
                crate::mls::Error::Blocked(_) => *ack = false,
                crate::mls::Error::Stalled(_) => crate::mls_conn::keep_stalled(
                    m,
                    gid.as_bytes(),
                    epoch,
                    &bytes,
                    message,
                    group_seq,
                    now_secs(s),
                ),
                _ => {}
            }
            // 처리 실패(규칙 밖·막힘이 아님): 확정되면 내 몫이 깨진 것 — 다시 들어간다(§4-7).
            let broken = rejoin_if_final(&e);
            if group_seq.is_none() {
                push(vote("commit_fail"));
                if broken {
                    if let Ok(mut f) = s.failed_commits.lock() {
                        let committer = message
                            .pointer("/from/device_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        f.insert((gid.to_owned(), epoch, hash), committer);
                    }
                }
            } else if broken
                && s.rejoin_once
                    .lock()
                    .is_ok_and(|mut r| r.insert((gid.to_owned(), epoch)))
            {
                enqueue_rejoin(s, m, gid);
            }
            None
        }
    }
}

/// #819: 깨짐 fail 한 Commit 이 무효로 끝난 셈으로 다시 들지. 서로 다른 기기가 낸 Commit 둘이면 2번(낸 쪽이 아니라 내가 깨진
/// 것), 낸 기기가 하나뿐이면 그 기기가 깨졌을 수도 있어 3번.
fn void_rejoin(n: u32, committers: usize) -> bool {
    (committers >= 2 && n >= 2) || n >= 3
}

/// 확정된 Commit 을 처리하다 난 이 오류면 내 몫이 깨진 것 — 다시 든다. MLS 처리 오류와 꼴(디코드) 오류(hosted 11-04 B: 창 끝에
/// 아무도 거르지 않고 확정된 Commit 이 꼴부터 깨졌으면 돌아온 기기가 그 그룹에서 멈춘 채 남았다). 규칙 밖(`Rejected`)은 넣지
/// 않는다 — 규칙 밖 Commit 을 다시 들기로 받아들이게 된다.
fn rejoin_if_final(e: &crate::mls::Error) -> bool {
    matches!(e, crate::mls::Error::Mls(_) | crate::mls::Error::Codec)
}

/// #1947: 기능 표시가 없는 relay 로 가는 status 의 중단 사유 `undeliverable` 을 `session_exited` 로(그 밖엔 그대로). 중단
/// 사유는 필수 칸이라 뺄 수 없다 — 보낸 쪽에는 「에이전트가 꺼져 중단」으로 보이지만 닫힘·다시 보내기는 맞다.
fn lower_undeliverable(frame: &str) -> String {
    if !frame.contains("\"undeliverable\"") {
        return frame.to_owned();
    }
    let Ok(mut f) = serde_json::from_str::<Value>(frame) else {
        return frame.to_owned();
    };
    if f["abort_reason"] != "undeliverable" {
        return frame.to_owned();
    }
    f["abort_reason"] = Value::from("session_exited");
    f.to_string()
}

/// #1248: 기능 표시가 없는 relay 로 가는 status 에서 `agent_unavailable` 칸만 뺀다(그 밖엔 그대로).
fn without_agent_unavailable(frame: &str) -> String {
    if !frame.contains("\"agent_unavailable\"") {
        return frame.to_owned();
    }
    let Ok(mut f) = serde_json::from_str::<Value>(frame) else {
        return frame.to_owned();
    };
    if let Some(o) = f.as_object_mut() {
        o.remove("agent_unavailable");
    }
    f.to_string()
}

async fn flush_one(s: &Shared, ws: &mut Ws, seq: Option<i64>) -> Result<Option<Inflight>, ()> {
    let Some(seq) = seq else {
        return Ok(None);
    };
    let item = match s.store.get(seq) {
        Ok(Some(i)) => i,
        Ok(None) => return Ok(None),
        Err(e) => {
            tracing::warn!(error = %e, "큐 읽기 실패");
            return Ok(None);
        }
    };
    // blob 으로 올리는 중인 큰 Handshake(§5c) — 다 올리면 send 로 바뀐다. 첨부·프로필 사진 행은 frame 이 아니라 올리기 작업이
    // 맡는다(연결 루프가 맨 앞을 보고 띄움). 루프가 맨 앞을 본 뒤 여기 오기 전에 그 행이 새로 들어올 수 있다 — 그대로 보내면
    // 빈 frame 이 relay 에 가 protocol 오류가 나고, 행은 빠져 사진·첨부가 조용히 사라졌다(#536). 다음 차례에 맡긴다.
    if matches!(
        item.kind.as_str(),
        "mls_blob" | "upload" | "avatar" | "org_avatar"
    ) {
        return Ok(None);
    }
    // 같은 까닭으로 아직 봉인 안 한 send 행([`mls_head`] 가 맡는 것 — 빈 frame·옛 box)도 보내지 않는다. 보내면 빈 frame 이 가고
    // ack 가 오지 않아 큐가 그 행에서 멈췄다(#536).
    if s.mls.is_some()
        && item.kind == "send"
        && (item.frame.is_empty() || item.frame.contains(r#""enc":"box""#))
    {
        return Ok(None);
    }
    let frame = if item.kind == "status"
        && !s
            .agent_unavailable_ok
            .load(std::sync::atomic::Ordering::Relaxed)
    {
        without_agent_unavailable(&item.frame)
    } else {
        item.frame.clone()
    };
    let frame = if item.kind == "status"
        && !s
            .abort_undeliverable_ok
            .load(std::sync::atomic::Ordering::Relaxed)
    {
        lower_undeliverable(&frame)
    } else {
        frame
    };
    if !send_text(ws, frame).await {
        return Err(());
    }
    if item.kind == "send" {
        Ok(Some(Inflight {
            sent: Instant::now(),
            seq: item.seq,
            msg_id: item.msg_id.unwrap_or_default(),
            to_user: item.peer.unwrap_or_default(),
        }))
    } else {
        // 답 없는 프레임(session.publish·presence.set·profile.update 등) — 보내자마자 빼면 닫히는 연결(승인 닫기·망 끊김)에서
        // 조용히 사라진다. 뒤에 ping 을 하나 보내 그 pong 이 오면 뺀다([`settle_unacked`], 설계 리뷰 11-10). 그동안은 다시 고르지
        // 않고, 연결이 끊기면 새 연결에서 다시 보낸다.
        let Some(n) = ws.ping_counted().await else {
            return Err(());
        };
        if let Ok(mut u) = s.unacked_rows.lock() {
            u.push((item.seq, n));
        }
        Ok(None)
    }
}

/// 받은 pong 수가 `pongs` — 그 번호 이하의 ping 뒤에 보낸 답 없는 행은 relay 가 처리했으니 큐에서 뺀다.
fn settle_unacked(s: &Shared, pongs: u64) {
    let done: Vec<i64> = match s.unacked_rows.lock() {
        Ok(mut u) => {
            let (d, keep): (Vec<_>, Vec<_>) = u.drain(..).partition(|(_, n)| *n <= pongs);
            *u = keep;
            d.into_iter().map(|(q, _)| q).collect()
        }
        Err(_) => return,
    };
    for q in done {
        if let Err(e) = s.store.remove(q) {
            tracing::warn!(error = %e, "큐 삭제 실패");
        }
    }
}

async fn emit(s: &Shared, i: Inbound) -> Result<(), End> {
    s.inbound.send(i).await.map_err(|_| End::Shutdown)
}

/// #846 ①: 마지막 relay `groups` 의 그룹 중 이 기기에 MLS 그룹이 없는 것을 세어 바뀌었으면 [`Inbound::GroupsJoining`]. `groups` 를
/// 받기 전엔 모른다(내지 않음). `groups` 를 받을 때(`fresh`)가 아니면 마지막 값이 0 일 때 세지 않는다 — 다 든 뒤 나간 그룹이
/// 다음 `groups` 까지 '들어가는 중' 으로 남지 않게.
async fn joining_update(s: &Shared, m: &Mls, fresh: bool) -> Result<(), End> {
    let Some(groups) = s.joining_sent.lock().ok().and_then(|j| {
        let skip = !fresh
            && j.1
                .as_ref()
                .is_some_and(std::collections::BTreeSet::is_empty);
        (!skip).then(|| j.0.clone()).flatten()
    }) else {
        return Ok(());
    };
    let missing: std::collections::BTreeSet<String> = groups
        .into_iter()
        .filter(|g| crate::mls_conn::load(m, g.as_bytes()).is_none())
        .collect();
    let changed = s
        .joining_sent
        .lock()
        .is_ok_and(|mut j| j.1.replace(missing.clone()).as_ref() != Some(&missing));
    if changed {
        emit(
            s,
            Inbound::GroupsJoining {
                missing: missing.into_iter().collect(),
            },
        )
        .await?;
    }
    Ok(())
}

async fn reject(
    s: &Shared,
    ack_tx: &mpsc::UnboundedSender<String>,
    message: Value,
    reason: RejectReason,
) -> Result<(), End> {
    let msg_id = message
        .get("msg_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    tracing::warn!(msg_id, reason = reason.code(), "수신 재검증 실패");
    let ack = AckHandle {
        msg_id: msg_id.clone(),
        tx: ack_tx.clone(),
    };
    emit(
        s,
        Inbound::Rejected {
            msg_id,
            reason,
            message,
            ack,
        },
    )
    .await
}

/// 재검증 뒤 '내가 보낸 request' 를 적는다 — 1:1 사본(`OwnCopy`)과 #1226 그룹 안 멘션 요청. 그룹 안 요청은 `group` 머리가 있어
/// [`keys::verify`] 가 `OwnCopy` 가 아니라 그룹 길(`Ok`)로 판정한다 — 그래서 내 다른 기기가 그룹에서 에이전트를 불렀을 때 이 기기는
/// 보낸 기록이 없어 그 회신을 unknown_delivery 로 버렸다(ADR 0008 결정 2 어김). 서명이 폐기 안 된 내 기기일 때만.
fn note_own_send(s: &Shared, message: &Value, verdict: &crate::Result<Verdict>) {
    let own = match verdict {
        Ok(Verdict::OwnCopy) => true,
        Ok(Verdict::Ok) => own_group_request(&s.store, &s.config.user, message),
        _ => false,
    };
    if own {
        note_own_request(s, message);
    }
}

/// 그룹 안(`group` 머리·그룹 주소) request 를 폐기 안 된 내 기기가 서명했나(#1226). 서명·`from` 사용자 = 서명 기기 사용자는
/// [`keys::verify`] 가 이미 봤다.
fn own_group_request(store: &Store, me: &str, message: &Value) -> bool {
    if message.get("kind").and_then(Value::as_str) != Some("request")
        || crate::group_io::group_context(message).is_none()
    {
        return false;
    }
    let from_me = message
        .pointer("/from/address")
        .and_then(Value::as_str)
        .and_then(|a| a.split('@').next())
        == Some(me);
    let device = message
        .pointer("/from/device_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    from_me
        && store
            .peer(device)
            .ok()
            .flatten()
            .is_some_and(|p| p.user == me && p.trust != outbox::Trust::Revoked)
}

/// 내 다른 기기가 상대에게 보낸 것의 사본: Handshake(Commit)는 처리해 epoch 를 따라가고, 응용 메시지는 열어 코어에 '보낸 글'로
/// 넘긴다(§7 10-27 결정 — chat·reply·rejected·request·reaction(#626), system 은 거두기만). 그 밖은 받았다고만 한다.
/// #845 §7-53: 내 다른 기기가 보낸 request 사본(서명이 내 기기 — [`Verdict::OwnCopy`])도 '내가 보낸 것'으로 적는다. 아니면 그
/// 요청의 회신·거절이 이 기기에서 `reply_to` 대조([`keys::verify`] — `sent_to`)에 걸려 unknown_delivery 로 버려진다(ADR 0008
/// 결정 2: 내가 보낸 것의 답은 내 모든 기기가 받는다). 같은 MLS 그룹 순서(1:1·그룹)라 사본이 회신보다 먼저 온다.
fn note_own_request(s: &Shared, message: &Value) {
    if message.get("kind").and_then(Value::as_str) != Some("request") {
        return;
    }
    let (Some(id), Some(to_user)) = (
        message.get("msg_id").and_then(Value::as_str),
        message
            .pointer("/to/address")
            .and_then(Value::as_str)
            .and_then(|a| a.split('@').next()),
    ) else {
        return;
    };
    if let Err(e) = s.store.mark_sent(id, to_user) {
        tracing::warn!(error = %e, "내 다른 기기 요청 사본의 보낸 기록 실패");
    }
}

async fn own_copy(
    s: &Shared,
    ack_tx: &mpsc::UnboundedSender<String>,
    message: Value,
    group_seq: Option<u64>,
) -> Result<(), End> {
    let shown = match message.get("kind").and_then(Value::as_str) {
        Some("mls" | "chat" | "reply" | "rejected" | "request" | "reaction") => true,
        Some("system") => message.get("reason").and_then(Value::as_str) == Some("withdrawn"),
        _ => false,
    };
    if shown {
        return deliver(s, ack_tx, message, false, group_seq).await;
    }
    if let Some(id) = message.get("msg_id").and_then(Value::as_str) {
        let _ = ack_tx.send(id.to_owned());
    }
    Ok(())
}

/// 재검증을 통과한(또는 보류할) 메시지의 봉투를 열어 core 에 넘긴다(e2e-envelope §3.4·§5).
/// `system` 은 빈 평문이어야 하고, 그 밖은 봉투를 열어 `body` 를 평문으로 바꾼다. 이 기기 앞 항목이 없으면 `Unreadable`.
async fn deliver(
    s: &Shared,
    ack_tx: &mpsc::UnboundedSender<String>,
    message: Value,
    held: bool,
    group_seq: Option<u64>,
) -> Result<(), End> {
    let msg_id = message
        .get("msg_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let kind = message
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if kind != "mls"
        && message.get("mls_group").is_some()
        && s.holding.load(std::sync::atomic::Ordering::SeqCst)
    {
        tracing::info!(
            msg_id,
            "끊는 중 — 그룹 글을 받지 않음(폐기 뒤 새 기기로 다시 온다)"
        );
        return Ok(());
    }
    // 받는 판 범위 밖(v0 평문 등)은 열지 않는다 — relay 도 거부하지만 서버는 반신뢰다(다운그레이드 방지, e2e-envelope §8).
    // 판이 섞여 돈다(#598 — 메시지 v 는 쓰는 칸의 판): [PROTOCOL_MIN, min(내 판, MESSAGE_V_MAX)](#613 — 판 11 은 연결 판).
    let version_ok = message.get("v").and_then(Value::as_u64).is_some_and(|v| {
        (u64::from(lodelai_protocol::PROTOCOL_MIN)
            ..=u64::from(s.config.protocol.min(lodelai_protocol::MESSAGE_V_MAX)))
            .contains(&v)
    });
    // 묶음 22 §9: 이 MLS 메시지의 그룹 막힘 상태가 바뀌면 코어에 알린다(처리 뒤 견줌).
    let conv = s.mls.as_deref().filter(|_| version_ok).and_then(|m| {
        let mls_msg =
            kind == "mls" || message.pointer("/body/enc").and_then(Value::as_str) == Some("mls");
        let (gid, conversation) =
            crate::mls_conn::conversation_of(&dir_view(s), &message, &s.config.user, &s.me_address)
                .filter(|_| mls_msg)?;
        crate::mls_conn::remember_conv(m, &gid, &conversation);
        let _ = m.provider.storage().update_seen(&gid, s.clock.now().0);
        let lost = |gid: &[u8]| m.provider.storage().lost(gid).ok().flatten();
        let before = (crate::mls_conn::blocked(m, &gid), lost(&gid));
        let new = crate::mls_conn::load(m, &gid).is_none();
        Some((m, gid, conversation, before, new))
    });
    let r = deliver_in(
        s, ack_tx, message, held, group_seq, kind, version_ok, msg_id,
    )
    .await;
    if let Some((m, gid, conversation, before, new)) = conv {
        // 방금 들어갔다 — 마지막 수단 KeyPackage 로 들어왔으면 그 그룹이 Update 때다(§7). 그 뒤 쓰는 글보다 먼저 나가게 지금 본다.
        if new && crate::mls_conn::load(m, &gid).is_some() {
            // Welcome 으로 든 것도 '들기 끝'이다(#616) — 그 전에 넣어 물러서 있던 다시 들기 행(혼자 남은 새 기기의 §9 ① 바로 들기 등)이
            // 뒤늦게 external commit 을 한 번 더 내면, 그 확정 전 틈에 온 글을 이 기기가 읽지 못한다. 겹친 행으로 빼게 적는다.
            if let Ok(mut r) = s.rejoined.lock() {
                r.insert(gid.clone(), s.clock.now().0);
            }
            if let Ok(mut q) = s.unreadable_queue.lock() {
                q.release(&gid);
            }
            if let Ok(mut at) = s.update_checked.lock() {
                *at = None;
            }
            due_updates(s, m);
        }
        // 막힘이 바뀌었거나 막힌 동안 처음 글을 버렸다(lost_since).
        let st = m.provider.storage();
        let state = crate::mls_conn::blocked(m, &gid);
        let mut lost_since = st.lost(&gid).ok().flatten();
        // 막힘 없이 잃은 글 표시가 있으면(풀림·§12-27 ⓐ rejoin_needed) 지우고 반드시 알린다 — 지우기만 하고 앞과 같다고 건너뛰면
        // 표시가 사라진다.
        let released = state.is_none() && lost_since.is_some();
        if released {
            lost_since = st.take_lost(&gid).ok().flatten();
        }
        if released || (state, lost_since) != before {
            emit(
                s,
                Inbound::ConversationSync {
                    conversation,
                    state,
                    lost_since,
                },
            )
            .await?;
        }
    }
    r
}

#[allow(clippy::too_many_arguments)]
async fn deliver_in(
    s: &Shared,
    ack_tx: &mpsc::UnboundedSender<String>,
    mut message: Value,
    held: bool,
    group_seq: Option<u64>,
    kind: String,
    version_ok: bool,
    msg_id: String,
) -> Result<(), End> {
    let kind = kind.as_str();
    // 묶음 22: Handshake(kind mls)는 코어에 가지 않는다 — 처리하고 ack(디렉터리가 늦으면 ack 하지 않아 다시 받는다).
    if kind == "mls" {
        let mut joined_peer = None;
        let handled = match s.mls.as_deref() {
            Some(m) if version_ok => {
                let dir = dir_view(s);
                let before = crate::mls_conn::pair_leaves(m, &dir, &message);
                let h = crate::mls_conn::handle_handshake(
                    m,
                    &dir,
                    &s.config.user,
                    &message,
                    now_secs(s),
                );
                // #839: 이 Welcome 으로 1:1 그룹이 방금 생겼다 — 그 대화의 물러선 send 행을 깨운다.
                if before.is_none() {
                    if let Some((gid, _)) = crate::mls_conn::pair_leaves(m, &dir, &message) {
                        if let Ok(mut j) = s.pair_joined.lock() {
                            j.insert(gid);
                        }
                        s.wake.notify_one();
                    }
                }
                // g025g: 상대의 새 잎이 들었으면 코어가 기기 바뀜으로 돌아온 글을 다시 보내게.
                if let (Some((gid, old)), Some((_, new))) =
                    (before, crate::mls_conn::pair_leaves(m, &dir, &message))
                {
                    let me = s.config.keys.device_id().as_str().to_owned();
                    let mine = crate::mls_rules::Directory::devices(&dir, &s.config.user);
                    let fresh = new.iter().any(|d| {
                        !old.contains(d) && *d != me && !mine.iter().any(|x| x.device_id == *d)
                    });
                    if fresh {
                        if let Some(g) = crate::mls_conn::load(m, &gid) {
                            joined_peer = Some(task_peer(s, &dir, &g));
                        }
                    }
                }
                h
            }
            _ => crate::mls_conn::Handled::Done,
        };
        if let Some(user) = joined_peer.filter(|u| *u != s.config.user) {
            emit(s, Inbound::RecipientRejoined { user }).await?;
        }
        if let crate::mls_conn::Handled::Rejoin(gid) = &handled {
            if let Some(m) = s.mls.as_deref() {
                enqueue_rejoin(s, m, gid);
            }
        }
        // #725: 1:1 Handshake 도 디렉터리 때문에 또 다시면 당겨 온다 — 그룹 Commit 과 같은 규칙.
        if let crate::mls_conn::Handled::RetryDir(key) = &handled {
            if s.dir_pulls
                .lock()
                .is_ok_and(|mut p| retry_pull(&mut p, key, s.clock.now().0))
            {
                tracing::info!("디렉터리를 당겨 온다(#725, Handshake)");
                if let Ok(mut v) = s.out_frames.lock() {
                    v.push(json!({"t": "directory.list"}).to_string());
                }
            }
        } else if let Some(key) = handshake_key(&message) {
            // 디렉터리 Retry 가 아니게 처리했다 — 그 대화의 수를 0 으로.
            if let Ok(mut p) = s.dir_pulls.lock() {
                if let Some(e) = p.get_mut(&key) {
                    e.0 = 0;
                }
            }
        }
        if !matches!(
            handled,
            crate::mls_conn::Handled::Retry | crate::mls_conn::Handled::RetryDir(_)
        ) {
            let _ = ack_tx.send(msg_id);
        }
        return Ok(());
    }
    let mls_body = message.pointer("/body/enc").and_then(Value::as_str) == Some("mls");
    // 그룹 변경 Commit(묶음 22 h1) — 코어에는 확정 때 GroupUpdate 로만.
    if kind == "group"
        && mls_body
        && message.pointer("/body/wire").and_then(Value::as_str) == Some("commit")
    {
        let ack = match (s.mls.as_deref(), version_ok) {
            (Some(m), true) => {
                let ack = group_commit_in(s, m, &message, group_seq).await?;
                // Welcome 으로 이 기기에 그룹이 생겼을 수 있다(#846 ①).
                joining_update(s, m, false).await?;
                ack
            }
            _ => true,
        };
        if ack {
            let _ = ack_tx.send(msg_id);
        }
        return Ok(());
    }
    let opened = if !version_ok {
        Err(EnvelopeError::BadEnvelope("v"))
    } else if mls_body {
        match s.mls.as_deref() {
            Some(m) => crate::mls_conn::open_app(m, &dir_view(s), &message, now_secs(s)),
            None => Err(EnvelopeError::Unreadable),
        }
    } else if kind == "system" {
        let empty_plain = message.pointer("/body/enc").and_then(Value::as_str) == Some("plain")
            && message.pointer("/body/text").and_then(Value::as_str) == Some("");
        if empty_plain {
            Ok(String::new())
        } else {
            Err(EnvelopeError::BadEnvelope("system 은 빈 평문"))
        }
    } else {
        // box 봉투(묶음 22 전)는 relay 가 받지 않는다 — MLS·빈 system 밖은 꼴 오류.
        Err(EnvelopeError::BadEnvelope("enc"))
    };
    let ack = AckHandle {
        msg_id,
        tx: ack_tx.clone(),
    };
    // 그룹 변경 app op(MLS)는 core 로 넘기지 않고 여기서 처리한다(ack 도 여기서). MLS 아닌 kind group 은 꼴 오류.
    if message.get("kind").and_then(Value::as_str) == Some("group") && mls_body {
        // MLS 그룹의 app op(§12-13 ②·§12-23): leave·rename. 못 열면 버린다(그룹 밖이거나 지난 epoch).
        ack.ack();
        if let (Ok(text), Some(m)) = (opened, s.mls.as_deref()) {
            group_app_in(s, m, &message, &text, group_seq).await?;
        }
        return Ok(());
    }
    if message.get("kind").and_then(Value::as_str) == Some("group") {
        return reject(s, ack_tx, message, RejectReason::BadEnvelope).await;
    }
    // MLS 응용 메시지 평문(§12-17): 머리 한 줄 + 본문 원 바이트. 첨부면 묶음 15 json1 으로 다시 엮어 아래 펼치기로.
    let mut mls_files = false;
    let mut origin = serde_json::Map::new();
    // 처음 출처 칸은 내가 보낸 것(내 다른 기기 → 서명 확인이 OwnCopy 로 가른 것)만 믿는다(#490 28 §2).
    let from_me = message
        .pointer("/from/address")
        .and_then(Value::as_str)
        .and_then(|a| a.split('@').next())
        == Some(s.config.user.as_str());
    let opened = match opened {
        Ok(t) if mls_body => match crate::mls_conn::split_plaintext(&t) {
            Some((_, Some(json1), o)) => {
                mls_files = true;
                origin = o;
                Ok(json1)
            }
            Some((body, None, o)) => {
                origin = o;
                Ok(body)
            }
            None => Err(EnvelopeError::BadEnvelope("mls_plaintext")),
        },
        other => other,
    };
    let pt_json1 =
        message.pointer("/body/pt").and_then(Value::as_str) == Some("json1") || mls_files;
    let has_blobs = message.get("blobs").is_some();
    match opened {
        // 첨부(묶음 15): pt=json1 이면 펼치고 받을 것을 적는다. 모양이 틀리거나 헤더 blobs 와 어긋나면 bad_envelope.
        Ok(text) if pt_json1 || has_blobs => {
            let unpacked = if pt_json1 && has_blobs {
                crate::files::unpack(&message, &text)
            } else {
                None
            };
            let Some((body, jobs)) = unpacked else {
                tracing::warn!(msg_id = ack.msg_id, "첨부 본문이 헤더와 맞지 않음");
                return reject(s, ack_tx, message, RejectReason::BadEnvelope).await;
            };
            // held 면 믿을 때까지 받지 않는다(§4a — 확인 안 한 기기가 디스크를 채우지 못하게). 코어가 release·drop 한다.
            for d in &jobs {
                if let Err(e) = s.store.add_download(d, held) {
                    tracing::warn!(error = %e, "받을 첨부 기록 실패");
                }
            }
            message["body"] = body;
            crate::mls_conn::origin_into(&mut message["body"], origin, from_me);
            if held {
                emit(s, Inbound::Held { message, ack }).await
            } else {
                emit(s, Inbound::Deliver { message, ack }).await
            }
        }
        Ok(text) => {
            message["body"] = json!({"enc": "plain", "text": text});
            crate::mls_conn::origin_into(&mut message["body"], origin, from_me);
            if held {
                emit(s, Inbound::Held { message, ack }).await
            } else {
                emit(s, Inbound::Deliver { message, ack }).await
            }
        }
        Err(EnvelopeError::Unreadable) => {
            message["body"] = json!({"enc": "plain", "text": ""});
            // 0.2.6 #809: 그 ack 에 '못 엶'을 싣게 적어 둔다(relay 가 보낸 쪽에 알린다).
            if let Ok(mut u) = s.unreadable_acks.lock() {
                u.insert(ack.msg_id().to_owned());
            }
            // 내가 뒤처진 것이면 다시 들 때까지 보고를 쥐고, 아니면 차례대로 흘린다(한꺼번에 몰아 내지 않는다).
            let held_for = rejoin_if_lost(s, &message);
            if let Ok(mut q) = s.unreadable_queue.lock() {
                q.push(ack.msg_id(), held_for);
            }
            emit(s, Inbound::Unreadable { message, ack }).await
        }
        Err(e) => {
            tracing::warn!(msg_id = ack.msg_id, error = %e, "봉투를 열 수 없음");
            reject(s, ack_tx, message, RejectReason::BadEnvelope).await
        }
    }
}

/// 못 엶 보고를 한 번에 몰아 내지 않는다(0.2.6 §1-10 고침, unreadable-backlog 판정). 못 엶 보고 하나는 보낸 기기의 다시
/// 보내기 하나를 시킨다 — 뒤처진 기기가 쌓인 글 100개를 한꺼번에 보고하면 다시 들기 전이라 다시 온 것도 못 열고(헛걸음,
/// 보낸 화면엔 '열지 못함'으로 굳는다), relay 의 시간당 상한·수신 속도 상한을 친다(11-11 실기).
/// - 이 기기가 뒤처져(잃음·뒤처짐 — [`rejoin_if_lost`]) 못 연 글은 그 대화에 다시 들 때까지 ack 를 쥔다(`held`). 보낸 화면은
///   '보냄'에 머문다(꺼져 있는 기기와 같다).
/// - 다시 들기가 끝나거나 그만두면 그 대화의 것을 `ready` 로 옮긴다. 그 밖의 못 엶(보낸 쪽이 뒤처짐)은 바로 `ready`.
/// - `ready` 는 새 글부터 [`UNREADABLE_REPORT_GAP`] 마다 하나, 한 시간 [`UNREADABLE_REPORTS_PER_HOUR`] 건까지만 나간다(남은
///   것은 다음 시간에). 코어가 그 글을 저장하고 ack 한 뒤에만(`acked`).
///
/// 메모리에만 둔다 — 앱이 꺼지면 ack 안 한 글을 relay 가 다시 주고 같은 판정을 다시 탄다.
#[derive(Default)]
pub struct UnreadableQueue {
    /// 다시 들기를 기다리는 글(대화 gid → msg_id).
    held: std::collections::HashMap<Vec<u8>, Vec<String>>,
    /// 보고할 차례를 기다리는 글(msg_id 오름차순 — 끝에서 꺼내 새 글부터).
    ready: Vec<String>,
    /// 이 줄에 있는 모든 글(`held` + `ready`).
    ids: std::collections::HashSet<String>,
    /// 코어가 ack 한 글(저장이 끝났다) — 보고는 그 뒤에만.
    acked: std::collections::HashSet<String>,
    /// 지난 한 시간에 보고한 때.
    sent: std::collections::VecDeque<Instant>,
    /// 마지막으로 보고한 때.
    last: Option<Instant>,
}

/// 못 엶 보고 사이 틈(초당 5건쯤).
const UNREADABLE_REPORT_GAP: Duration = Duration::from_millis(200);
/// 한 시간에 내는 못 엶 보고 상한(relay 의 시간당 상한 100 아래).
const UNREADABLE_REPORTS_PER_HOUR: usize = 90;

impl UnreadableQueue {
    /// 못 연 글을 줄에 넣는다. `held_for` 가 있으면 그 대화에 다시 들 때까지 쥔다. 이미 줄에 있으면(다시 접속해 다시 받은 글)
    /// 그대로 둔다.
    fn push(&mut self, msg_id: &str, held_for: Option<Vec<u8>>) {
        if !self.ids.insert(msg_id.to_owned()) {
            return;
        }
        match held_for {
            Some(gid) => self.held.entry(gid).or_default().push(msg_id.to_owned()),
            None => self.ready_push(msg_id.to_owned()),
        }
    }

    fn ready_push(&mut self, id: String) {
        let at = self.ready.partition_point(|x| x.as_str() < id.as_str());
        self.ready.insert(at, id);
    }

    /// 그 대화의 다시 들기가 끝났다(또는 그만뒀다) — 쥐고 있던 글을 보고할 줄로.
    fn release(&mut self, gid: &[u8]) {
        for id in self.held.remove(gid).unwrap_or_default() {
            self.ready_push(id);
        }
    }

    /// 쥔 글을 모두 보고할 줄로(어느 대화의 다시 들기가 그만뒀는지 모를 때).
    fn release_all(&mut self) {
        let gids: Vec<Vec<u8>> = self.held.keys().cloned().collect();
        for gid in gids {
            self.release(&gid);
        }
    }

    /// 코어가 그 글을 ack 했다. 이 줄의 글이면 참(지금 보내지 않는다 — 차례에 [`Self::next`] 가 낸다).
    fn acked(&mut self, msg_id: &str) -> bool {
        if !self.ids.contains(msg_id) {
            return false;
        }
        self.acked.insert(msg_id.to_owned());
        true
    }

    /// 줄에서 뺀다(못 엶을 모르는 relay — 평소 ack 로 바로 보낸다).
    fn forget(&mut self, msg_id: &str) {
        if self.ids.remove(msg_id) {
            self.acked.remove(msg_id);
            self.ready.retain(|x| x != msg_id);
            for v in self.held.values_mut() {
                v.retain(|x| x != msg_id);
            }
        }
    }

    /// 지금 보고할 글 하나(새 글부터) — 틈·시간당 상한 안에서, 코어가 ack 한 것만.
    fn next(&mut self, now: Instant) -> Option<String> {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < UNREADABLE_REPORT_GAP)
        {
            return None;
        }
        while self
            .sent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(3600))
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= UNREADABLE_REPORTS_PER_HOUR {
            return None;
        }
        let at = self.ready.iter().rposition(|id| self.acked.contains(id))?;
        let id = self.ready.remove(at);
        self.ids.remove(&id);
        self.acked.remove(&id);
        self.sent.push_back(now);
        self.last = Some(now);
        Some(id)
    }
}

/// 0.2.6 계약 §1-10: 못 연 응용 글로 이 기기가 상태를 잃었거나 뒤처진 것을 안다 — 스스로 다시 든다(relay 는 상태 잃음을 모른다,
/// E2E). ① 그 대화의 그룹이 로컬에 없다 ② 그룹은 있지만 글의 epoch 가 내 것보다 크다(내가 뒤처짐) — 미뤄 둔 Commit(확정 전·
/// 디렉터리 기다림)이 없을 때만, 그것이 풀리기를 먼저 기다린다. 글의 epoch 가 작으면(보낸 쪽 뒤처짐) §1 다시 보내기가 맡는다.
/// 중복 막기·물러서기는 [`enqueue_rejoin`] 그대로. 내가 그 대화의 잎이 아니면 다시 들기가 GroupInfo 없음으로 그만둔다.
///
/// 돌려주는 값 = 다시 들기를 청한 대화의 gid(이 기기가 뒤처진 것 — 그 글의 못 엶 보고는 다시 들 때까지 미룬다).
fn rejoin_if_lost(s: &Shared, message: &Value) -> Option<Vec<u8>> {
    let m = s.mls.as_deref()?;
    let h = message.get("mls_group").and_then(Value::as_str)?;
    let gid = crate::mls_conn::gid_of_header(h)?;
    let mine = crate::mls_conn::load(m, &gid).map(|g| g.epoch().as_u64());
    let theirs = message.get("epoch").and_then(Value::as_u64);
    let held = mine.is_some() && m.provider.storage().has_held(&gid).unwrap_or(true);
    if lost_needs_rejoin(mine, theirs, held) {
        tracing::info!(
            gid = h,
            ?mine,
            ?theirs,
            "못 연 글 — 그룹 없음·내가 뒤처짐, 스스로 다시 듦(§1-10)"
        );
        enqueue_rejoin(s, m, h);
        return Some(gid);
    }
    None
}

/// [`rejoin_if_lost`] 의 판정: 로컬 그룹이 없으면(`mine` None) 청한다(①). 있으면 글 epoch 가 내 것보다 크고 미뤄 둔 Commit 이
/// 없을 때만(②). 글 epoch 를 모르거나 작거나 같으면 청하지 않는다(보낸 쪽 뒤처짐 — §1 다시 보내기가 맡는다).
fn lost_needs_rejoin(mine: Option<u64>, theirs: Option<u64>, held: bool) -> bool {
    match (mine, theirs) {
        (None, _) => true,
        (Some(mine), Some(theirs)) => theirs > mine && !held,
        (Some(_), None) => false,
    }
}

/// 1:1 보내기 판정(§1-10 ③): 로컬 그룹이 없는 1:1 에서 Welcome 기다림이 끝났으면 다시 들기를 청하고(`Some(true)`), 그 대화의
/// 다시 들기 행을 기다리며 물러선 중이면 청하지 않고 다시 물러선다(`Some(false)`). 그 밖은 평소 시작(`None`).
fn pair_send_rejoin(welcome_over: bool, backing_off_for_rejoin: bool) -> Option<bool> {
    if welcome_over {
        Some(true)
    } else if backing_off_for_rejoin {
        Some(false)
    } else {
        None
    }
}

/// 1:1·내 기기 시작이 `epoch_taken` 으로 거절됐다(첫 글이 60초 늦던 것): 그 대화의 글을 전에 받은 적이 있으면
/// (`mls_conv` 가 남음 — 상태를 잃은 기기) Welcome 을 기다리지 않고 바로 다시 든다. 처음 만나는 대화면 동시 시작 경합이라
/// 상대 Welcome 을 기다린다(지금처럼).
fn start_taken_rejoins(group_missing: bool, known_conversation: bool) -> bool {
    group_missing && known_conversation
}

/// 그 행이 1:1·내 기기 대화의 스스로 다시 들기 일(task rejoin)인가.
fn task_rejoin_row(s: &Shared, seq: i64) -> bool {
    head_plain(s, seq).is_some_and(|(p, _)| {
        p.get("kind").and_then(Value::as_str) == Some(TASK_KIND)
            && p.get("task").and_then(Value::as_str) == Some("rejoin")
    })
}

/// 그 행이 1:1·내 기기 대화의 스스로 다시 들기 일(task rejoin)이면 그 그룹 id 의 머리글 꼴([`crate::mls_conn::header_of`] —
/// `rejoin_needed` 가 싣는 값과 같다).
fn task_rejoin_gid(s: &Shared, seq: i64) -> Option<String> {
    let (p, to) = head_plain(s, seq)?;
    (p.get("kind").and_then(Value::as_str) == Some(TASK_KIND)
        && p.get("task").and_then(Value::as_str) == Some("rejoin"))
    .then(|| {
        crate::mls_conn::header_of(
            &crate::mls_conn::conv(&s.config.user, to.split('@').next().unwrap_or_default()).gid,
        )
    })
}

/// 큐에 그 1:1·내 기기 대화(`gid`)의 스스로 다시 들기 일(task rejoin) 행이 있나.
fn pair_rejoin_queued(s: &Shared, gid: &[u8]) -> bool {
    pair_rejoin_seq(s, gid).is_some()
}

/// 큐에 있는 그 1:1·내 기기 대화(`gid`)의 스스로 다시 들기 일(task rejoin) 행(맨 앞 것).
fn pair_rejoin_seq(s: &Shared, gid: &[u8]) -> Option<i64> {
    s.store.items().ok().and_then(|items| {
        items.iter().map(|i| i.seq).find(|q| {
            head_plain(s, *q).is_some_and(|(p, to)| {
                p.get("kind").and_then(Value::as_str) == Some(TASK_KIND)
                    && p.get("task").and_then(Value::as_str) == Some("rejoin")
                    && crate::mls_conn::conv(
                        &s.config.user,
                        to.split('@').next().unwrap_or_default(),
                    )
                    .gid == gid
            })
        })
    })
}

/// [`Shared::pair_probe`] 의 꼴: 그룹 id → (묻는 중인 다시 들기 행, 그때).
pub type PairProbes = std::collections::HashMap<Vec<u8>, (Option<i64>, Instant)>;

/// #2222 「relay 에 그 1:1 그룹이 있다」는 답을 이만큼은 믿고 다시 묻지 않는다([`Shared::pair_probe`]).
const PAIR_PROBE_FRESH: Duration = Duration::from_secs(60);

/// `stale_epoch` 물러섬 상한: 2초부터 두 배씩 60초까지, 이 횟수(1시간 남짓 — relay 의 확정 전 Commit 수명)를 넘으면 실패.
const STALE_MAX: u32 = 70;

/// 그 그룹에 내 Commit 이 결과를 기다리는 중(pending)이라 이 행은 아직 봉인하지 못한다 — 잠깐 물러선 것으로 적는다(#2225).
/// 적지 않으면 [`pick_row`] 가 이 행을 기다림으로 세지 못해 틱마다 다시 뽑고, 다른 대상의 글까지 까닭 없이 멈춘다(실제 사고:
/// 풀리지 않은 pending 이 남은 그룹의 `self_update` 행 하나가 사흘 동안 큐 전체를 세웠다). `stale_epoch` 횟수는 건드리지 않는다
/// — 확정·무효가 오면 [`wake_stale`] 이 바로 푼다.
const PENDING_RECHECK: Duration = Duration::from_secs(2);
async fn pending_hold(s: &Shared, ws: &mut Ws, m: &Mls, seq: i64, gid: &str) -> Result<(), ()> {
    if let Ok(mut w) = s.row_wait.lock() {
        let tries = w.get(&seq).map_or(0, |(t, _)| *t);
        if tries == 0 && !w.contains_key(&seq) {
            tracing::info!(
                seq,
                "그 그룹에 내 Commit 이 결과를 기다리는 중 — 이 행은 그 뒤에"
            );
        }
        w.insert(seq, (tries, Instant::now() + PENDING_RECHECK));
    }
    pending_ask(s, ws, m, gid).await
}

/// #2230 임자 없는 pending 을 걷는 상한: relay 가 확정 전 Commit 을 무효로 하는 시간 + 그 결과가 오갈 틈 5분.
#[allow(clippy::cast_possible_wrap)]
const PENDING_GIVE_UP_MS: i64 =
    lodelai_protocol::constants::MLS_PENDING_MAX_S as i64 * 1000 + 5 * 60 * 1000;

/// #2230 [`Shared::pending_asks`] 한 칸.
#[derive(Debug, Clone, Copy, Default)]
pub struct PendingAsk {
    /// 답을 받았다(이번 물음).
    answered: bool,
    /// 상한 뒤에 물었다 — 이번 연결에서 다시 묻지 않는다.
    late: bool,
    /// 물은 때(벽시계 ms) — [`PENDING_ASK_EVERY_MS`] 가 지나면 다시 묻는다(#2266 ① — 오래 붙어 있는 기기에서 「같음」 뒤에
    /// 앞서 간 것을 놓치지 않게).
    at: i64,
    /// #2266 `stale_epoch` 를 거듭 받아 물은 행 — 그룹이 없다는 답이면 그 행을 바로 실패로 끝낸다.
    stale: Option<i64>,
}

/// #2266 같은 그룹 epoch 를 다시 묻는 간격(답을 받은 뒤).
const PENDING_ASK_EVERY_MS: i64 = 5 * 60 * 1000;

/// #2230 그 그룹의 내 pending 에 임자가 있나: 그 그룹 앞 봉인된 Commit 을 실은 행이 바깥함에 있다(보냈거나 보낼 것 — 그 결과를
/// 기다린다).
fn pending_owned(s: &Shared, gid: &str) -> bool {
    s.store.items().unwrap_or_default().iter().any(|i| {
        crate::mls_conn::frame_commit_hash(&i.frame).is_some()
            && head_plain(s, i.seq)
                .and_then(|(p, _)| crate::group_io::group_context(&p))
                .as_deref()
                == Some(gid)
    })
}

/// #2230 그 그룹의 다시 들기가 이미 걸려 있다(큐의 다시 들기 행·나가 있는 external commit) — 그 행이 GroupInfo 를 묻고 그룹을
/// 갈아 끼우니 따로 묻지 않는다(한 그룹에 물음이 둘이면 답을 가를 값이 없다, #2230 리뷰 7284645376).
fn rejoin_pending_for(s: &Shared, gid: &str) -> bool {
    s.rejoining.lock().is_ok_and(|r| r.contains_key(gid))
        || s.store
            .items()
            .unwrap_or_default()
            .iter()
            .any(|i| rejoin_row_gid(s, i.seq).as_deref() == Some(gid))
}

/// #2230 그룹의 행이 내 pending 때문에 섰다 — 임자가 없으면 relay 에 그 그룹의 epoch 를 묻는다(판단 7278540706 규칙 1·3). 묻는
/// 때: 이번 연결에서 처음, 그리고 상한이 지난 뒤 한 번. 틱마다 묻지 않는다.
async fn pending_ask(s: &Shared, ws: &mut Ws, m: &Mls, gid: &str) -> Result<(), ()> {
    if let Some(f) = pending_ask_frame(s, m, gid) {
        if !send_text(ws, f).await {
            return Err(());
        }
    }
    Ok(())
}

/// #2230 물을 차례면 `group_info.get` 프레임(물음 표시를 남김). 이미 물었고 다시 물을 때(상한 뒤 한 번)가 아니면 바깥함을
/// 훑지 않고 `None` — 막힌 행마다 2초마다 불리므로(#2265 리뷰 7285584082).
fn pending_ask_frame(s: &Shared, m: &Mls, gid: &str) -> Option<String> {
    epoch_ask_frame(s, m, gid, None)
}

/// #2230·#2266 그룹 epoch 물음 하나(한 표 — 한 그룹에 물음이 둘이면 답을 가를 값이 없다, #2266 리뷰 7285594982). `stale` 이 없으면
/// 임자 없는 내 pending 이 있을 때만, 있으면(그 행이 `stale_epoch` 를 거듭 받음) pending 과 상관없이 묻는다. 이미 물었으면
/// 답을 받은 뒤 상한이 막 지났거나 [`PENDING_ASK_EVERY_MS`] 가 지났을 때만 다시 묻고, 그 전엔 바깥함을 훑지 않고 `None`.
fn epoch_ask_frame(s: &Shared, m: &Mls, gid: &str, stale: Option<i64>) -> Option<String> {
    // 헤더 값 → 저장 id(group 은 같고, 1:1·내 기기 그룹은 base64 를 풀어야 한다 — #2273 리뷰 7287306471).
    let gb = crate::mls_conn::gid_of_header(gid)?;
    let g = crate::mls_conn::load(m, &gb)?;
    let pending = g.pending_commit().is_some();
    if !pending && stale.is_none() {
        return None;
    }
    let now = s.clock.now().0;
    let late = pending && {
        let since = crate::mls_conn::pending_since(m, &gb, g.epoch().as_u64(), now);
        now >= since.saturating_add(PENDING_GIVE_UP_MS)
    };
    let again = s.pending_asks.lock().is_ok_and(|a| match a.get(gid) {
        None => true,
        Some(p) => {
            p.answered
                && ((late && !p.late)
                    || now.saturating_sub(p.at) >= PENDING_ASK_EVERY_MS
                    || now < p.at)
        }
    });
    if !again || (pending && stale.is_none() && pending_owned(s, gid)) || rejoin_pending_for(s, gid)
    {
        return None;
    }
    if let Ok(mut a) = s.pending_asks.lock() {
        let keep = a.get(gid).and_then(|p| p.stale);
        a.insert(
            gid.to_owned(),
            PendingAsk {
                answered: false,
                late,
                at: now,
                stale: stale.or(keep),
            },
        );
    }
    tracing::info!(
        gid,
        epoch = g.epoch().as_u64(),
        late,
        stale = stale.is_some(),
        "relay 에 그룹 epoch 를 물음(임자 없는 pending·거듭된 stale_epoch)"
    );
    Some(json!({"t": "group_info.get", "group": gid}).to_string())
}

/// #2230 (#2265 리뷰 7285594008) 내 pending 이 있는 그룹을 주기 검사마다 훑는다 — 그 뒤에 줄 선 행이 없어도(사람 op 하나만 남음)
/// 묻고 상한 뒤 걷도록. 물음은 [`pending_ask_frame`] 과 같은 표로 연결마다 한 번·상한 뒤 한 번.
fn pending_sweep(s: &Shared, m: &Mls) {
    let groups = openmls_traits::OpenMlsProvider::storage(&m.provider)
        .pending_groups()
        .unwrap_or_default();
    for gb in groups {
        // 저장 id → 헤더 값(group 은 같고, 1:1·내 기기 그룹은 base64).
        let gid = crate::mls_conn::header_of(&gb);
        if let Some(f) = pending_ask_frame(s, m, &gid) {
            if let Ok(mut v) = s.out_frames.lock() {
                v.push(f);
            }
        }
    }
}

/// #2230 [`pending_ask`] 의 답(`group_info`) — 다시 들기 행의 것이 아닌 답이 그 그룹 물음이면 여기서 가른다. relay epoch 가 더
/// 크면 걷고 다시 든다. 같거나(작으면 WARN) 그룹이 없으면 상한이 지났을 때만 걷는다. 걷으면 사람 op 는 다시 내고(지금 그룹
/// 상태로 다시 보는 길), 못 하면 보이는 실패로 끝낸다.
async fn pending_answer(s: &Shared, m: &Mls, gid: &str, relay: Option<u64>) -> Result<(), End> {
    let asked = s
        .pending_asks
        .lock()
        .is_ok_and(|mut a| match a.get_mut(gid) {
            Some(p) if !p.answered => {
                p.answered = true;
                true
            }
            _ => false,
        });
    if !asked {
        return Ok(());
    }
    let Some(gb) = crate::mls_conn::gid_of_header(gid) else {
        return Ok(());
    };
    let Some(g) = crate::mls_conn::load(m, &gb) else {
        return Ok(());
    };
    if rejoin_pending_for(s, gid) {
        return Ok(());
    }
    let mine = g.epoch().as_u64();
    let stale = s
        .pending_asks
        .lock()
        .ok()
        .and_then(|a| a.get(gid).and_then(|p| p.stale));
    // #2266 ②: relay 가 그 그룹을 모른다(멤버 아님) — 거듭 stale_epoch 를 받던 행은 1시간 기다리지 않고 바로 보이는 실패.
    if relay.is_none() && stale.is_some() {
        if let Ok(mut a) = s.pending_asks.lock() {
            if let Some(p) = a.get_mut(gid) {
                p.stale = None;
            }
        }
        // 그 그룹의 물러선(stale_epoch 를 받은) 행을 한꺼번에 끝낸다 — 하나씩 5분 간격 물음을 기다리지 않게(#2273 리뷰 7287300007).
        let waiting: Vec<i64> = s
            .row_wait
            .lock()
            .map(|w| {
                w.iter()
                    .filter(|(_, (t, _))| *t > 0)
                    .map(|(q, _)| *q)
                    .collect()
            })
            .unwrap_or_default();
        for seq in waiting {
            if row_mls_gid(s, seq).as_deref() != Some(gid) {
                continue;
            }
            if let Ok(Some(item)) = s.store.get(seq) {
                tracing::warn!(
                    gid,
                    seq,
                    "stale_epoch 로 물러선 행 — relay 에 그 그룹이 없음, 실패로"
                );
                if let Ok(mut w) = s.row_wait.lock() {
                    w.remove(&seq);
                }
                fail_row(s, &item, "unroutable").await;
            }
        }
    }
    if g.pending_commit().is_none() || pending_owned(s, gid) {
        // #2266 내 pending 은 없고 행이 거듭 stale_epoch — relay 가 앞서 갔으면 다시 든다(그 행은 다시 든 뒤 새 epoch 로 봉인).
        if let Some(r) = relay.filter(|r| *r > mine) {
            tracing::warn!(
                gid,
                mine,
                relay = r,
                "stale_epoch 거듭 — relay 그룹이 앞서 감, 다시 듦"
            );
            enqueue_rejoin(s, m, gid);
        } else if let Some(r) = relay.filter(|r| *r < mine) {
            tracing::warn!(gid, mine, relay = r, "relay 그룹 epoch 가 이 기기보다 뒤");
        }
        return Ok(());
    }
    let now = s.clock.now().0;
    let since = crate::mls_conn::pending_since(m, &gb, mine, now);
    let late = now >= since.saturating_add(PENDING_GIVE_UP_MS);
    match relay {
        Some(r) if r > mine => {
            give_up_pending(s, m, gid, mine, "relay_epoch", Some(r), true).await?;
        }
        Some(r) => {
            if r < mine {
                tracing::warn!(
                    gid,
                    mine,
                    relay = r,
                    "relay 그룹 epoch 가 이 기기보다 뒤 — 시간 상한으로만 가름"
                );
            }
            if late {
                give_up_pending(s, m, gid, mine, "time", Some(r), false).await?;
            }
        }
        None => {
            if late {
                give_up_pending(s, m, gid, mine, "no_group", None, false).await?;
            } else {
                tracing::info!(
                    gid,
                    mine,
                    "relay 에 그 그룹이 없거나 멤버 아님 — 상한까지 기다림"
                );
            }
        }
    }
    Ok(())
}

/// #2230 임자 없는 내 pending 을 걷는다. `rejoin` 이면 다시 들기 행을 먼저 넣고(그 뒤에 다시 낸 변경이 줄 선다). 사람 op 는
/// 무효 때와 같은 길([`requeue_change`] — 봉인 때 지금 그룹 상태로 다시 본다)로 다시 내고, 횟수를 넘었거나 무엇이었는지 모르면
/// 그 변경 줄을 실패로 끝낸다(`commit_void`). `update`·duty 는 relay 가 다시 준다.
#[allow(clippy::too_many_arguments)]
async fn give_up_pending(
    s: &Shared,
    m: &Mls,
    gid: &str,
    epoch: u64,
    why: &str,
    relay: Option<u64>,
    rejoin: bool,
) -> Result<(), End> {
    let Some(gb) = crate::mls_conn::gid_of_header(gid) else {
        return Ok(());
    };
    let storage = openmls_traits::OpenMlsProvider::storage(&m.provider);
    let meta = storage
        .own_commit_meta(&gb, epoch, &s.me_address)
        .ok()
        .flatten();
    let change = storage.take_change(&gb, epoch).ok().flatten();
    let tries = s
        .commit_tries
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&(gid.to_owned(), epoch)))
        .map_or(0, |(n, _)| n);
    tracing::warn!(
        gid,
        epoch,
        why,
        ?relay,
        "임자 없는 내 Commit(pending)을 걷음"
    );
    crate::mls_conn::clear_pending(m, &gb);
    let _ = storage.drop_own_commit_meta(&gb, epoch, &s.me_address);
    if rejoin {
        enqueue_rejoin(s, m, gid);
    }
    let Some(change_id) = change else {
        wake_stale(s);
        return Ok(());
    };
    match meta {
        Some((op, subject))
            if matches!(op.as_str(), "create" | "add" | "remove" | "admin")
                && tries + 1 < VOID_MAX =>
        {
            requeue_change(s, m, gid, &op, subject.as_deref(), tries + 1, &change_id);
        }
        _ => {
            tracing::warn!(gid, epoch, "걷은 내 변경을 다시 낼 수 없음 — 실패");
            emit(
                s,
                Inbound::Nack {
                    msg_id: change_id,
                    reason: "commit_void".into(),
                    until: None,
                },
            )
            .await?;
        }
    }
    wake_stale(s);
    Ok(())
}

/// `stale_epoch` 로 돌아온 행을 물러서게 하고 `true`. 상한을 넘었으면 기록을 지우고 `false`(그 행은 nack 으로 실패).
fn stale_backoff(s: &Shared, seq: i64) -> bool {
    let Ok(mut w) = s.row_wait.lock() else {
        return true;
    };
    let tries = w.get(&seq).map_or(0, |(t, _)| *t) + 1;
    if tries > STALE_MAX {
        tracing::warn!(seq, "stale_epoch 가 {STALE_MAX}번 — 실패 처리");
        w.remove(&seq);
        return false;
    }
    let wait = Duration::from_secs(1u64 << tries.min(6)).min(BOOT_BACKOFF);
    w.insert(seq, (tries, Instant::now() + wait));
    true
}

/// 그룹 epoch 가 움직였다(확정·무효) — 물러선 행의 기다림만 풀고 횟수는 둔다(상한은 그대로 센다).
fn wake_stale(s: &Shared) {
    s.epoch_moved
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut w) = s.row_wait.lock() {
        let now = Instant::now();
        for (_, until) in w.values_mut() {
            *until = now;
        }
    }
    s.wake.notify_one();
}

/// `deliver` 프레임 하나(서명 검사 → blob·전달·거부·디렉터리 기다림).
async fn on_deliver(
    s: &Shared,
    ws: &mut Ws,
    frame: &Value,
    waiting: &mut VecDeque<Waiting>,
    directory_requested: &mut bool,
    ack_tx: &mpsc::UnboundedSender<String>,
) -> Result<(), End> {
    let Some(message) = frame.get("message").cloned() else {
        return Ok(());
    };
    let group_seq = frame.get("group_seq").and_then(Value::as_u64);
    // 그룹 끔(묶음 16 §3b): 꺼진 relay 는 보내지 않지만 반신뢰 — 저장·전달 없이 받았다고만 한다.
    if !s.config.groups && crate::is_group_message(&message) {
        let msg_id = message
            .get("msg_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        tracing::warn!(msg_id, "그룹 꺼짐 — 그룹 메시지를 버림");
        let _ = ack_tx.send(msg_id);
        return Ok(());
    }
    let verdict = keys::verify(&s.store, &message, &s.config.user, &s.config.server_name);
    note_own_send(s, &message, &verdict);
    // blob 칸이 있는 group Handshake(§5c) — 서명은 지금 본 그대로, 받아 채운 뒤 처리(ack 는 그때).
    if s.mls.is_some()
        && crate::mls_blob::has_blobs(&message)
        && matches!(verdict, Ok(Verdict::Ok | Verdict::Held | Verdict::OwnCopy))
    {
        let held = matches!(verdict, Ok(Verdict::Held));
        if let Ok(mut j) = s.blob_jobs.lock() {
            let id = message.get("msg_id").cloned();
            let dup = j.iter().any(|x| {
                    matches!(x, BlobJob::Deliver { message: m, .. } if m.get("msg_id") == id.as_ref())
                });
            if !dup {
                j.push_back(BlobJob::Deliver {
                    message,
                    held,
                    group_seq,
                });
            }
        }
        return Ok(());
    }
    match verdict {
        Ok(Verdict::Ok) => deliver(s, ack_tx, message, false, group_seq).await?,
        Ok(Verdict::Held) => deliver(s, ack_tx, message, true, group_seq).await?,
        Ok(Verdict::OwnCopy) => {
            // 접속 때 다시 받은 사본이면 relay 가 지금 보낸 쪽 상태를 싣는다(§7) — 서명 검사 뒤에 붙인다.
            let mut message = message;
            if let Some(v) = frame.get("sender_view").and_then(Value::as_str) {
                message["sender_view"] = Value::String(v.to_owned());
            }
            own_copy(s, ack_tx, message, group_seq).await?;
        }
        Ok(Verdict::Reject(r)) => reject(s, ack_tx, message, r).await?,
        Ok(Verdict::UnknownDevice(_)) => {
            if !*directory_requested
                && !send_text(ws, json!({"t": "directory.list"}).to_string()).await
            {
                return Err(End::AfterReady);
            }
            *directory_requested = true;
            waiting.push_back(Waiting {
                message,
                group_seq,
                since: Instant::now(),
                before_dir: None,
            });
        }
        Err(e) => {
            tracing::warn!(error = %e, "재검증 중 저장 오류 — ack 하지 않음(다시 온다)")
        }
    }
    Ok(())
}

/// g025g A7-b: 앞에 잡아 둔(이 접속의 디렉터리 전) deliver 를 순서대로 처리한다. 잡아 둔 것은 늘 waiting 의 앞쪽이다 —
/// 디렉터리를 기다리는 다른 것(UnknownDevice)은 디렉터리를 받은 뒤에만 생긴다.
async fn release_before_dir(
    s: &Shared,
    ws: &mut Ws,
    waiting: &mut VecDeque<Waiting>,
    directory_requested: &mut bool,
    ack_tx: &mpsc::UnboundedSender<String>,
) -> Result<(), End> {
    while waiting.front().is_some_and(|w| w.before_dir.is_some()) {
        if let Some(f) = waiting.pop_front().and_then(|w| w.before_dir) {
            on_deliver(s, ws, &f, waiting, directory_requested, ack_tx).await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_frame(
    s: &Shared,
    ws: &mut Ws,
    frame: Value,
    inflight: &mut Option<Inflight>,
    waiting: &mut VecDeque<Waiting>,
    directory_requested: &mut bool,
    dir_seen: &mut bool,
    ack_tx: &mpsc::UnboundedSender<String>,
) -> Result<(), End> {
    let t = frame.get("t").and_then(Value::as_str).unwrap_or_default();
    let msg_id = || {
        frame
            .get("msg_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    match t {
        "ack" | "nack" => {
            let id = msg_id();
            if inflight.as_ref().is_none_or(|f| f.msg_id != id) {
                // ack 로 행을 뺀 뒤 쥔 N+1 응용 메시지가 무효됐다(§12-13④·§12-14③). 이 기기는 pending 중에도 epoch N 으로
                // 봉인해(§12-21) 이 길로 올 일이 없고 평문도 남기지 않는다 — 다시 보낼 수 없으니 보내기 실패로 알린다.
                if t == "nack" && frame.get("reason").and_then(Value::as_str) == Some("commit_void")
                {
                    tracing::warn!(msg_id = id, "쥔 응용 메시지 무효 — 보내기 실패");
                    emit(
                        s,
                        Inbound::Nack {
                            msg_id: id,
                            reason: "commit_void".into(),
                            until: None,
                        },
                    )
                    .await?;
                }
                return Ok(());
            }
            let Some(f) = inflight.take() else {
                return Ok(());
            };
            let seq = f.seq;
            // 내 group Commit 이 거절됐다(stale_epoch·invalid_commit·unroutable…) — 쥔 pending Commit 을 버린다. 안 버리면 그
            // 그룹의 다음 행이 영영 기다린다. stale_epoch 면 아래에서 지금 epoch 로 다시 만든다.
            let mut create_failed = false;
            if t == "nack" {
                if let Some(m) = s.mls.as_deref() {
                    clear_own_commit(s, m, seq);
                    // 거절된 external commit(보낼 때 이미 merge 함) — 그 상태를 버린다(stale_epoch 면 행이 다시 GroupInfo 부터).
                    if let Some(gid) = rejoin_row_gid(s, seq) {
                        if s.rejoining
                            .lock()
                            .ok()
                            .and_then(|mut r| r.remove(&gid))
                            .is_some()
                        {
                            crate::mls_conn::drop_group(m, gid.as_bytes());
                        }
                        // 거절된 다시 들어가기(#577 실기 확인 ❌-1 — relay 가 거절하면 행이 빠져 이번 실행엔 다시 보지 않았다):
                        // 다음 디렉터리·주기 검사 때 다시 든다.
                        if let Ok(mut t) = s.orphan_tried.lock() {
                            t.remove(&gid);
                        }
                    }
                    // create Commit 이 stale 말고 거절됐다(KeyPackage 문제 등) — 새 KeyPackage 로 한 번 다시, 또 거절이면
                    // 혼자 남은 그룹을 지우고 만들기 실패(internal).
                    let reason = frame.get("reason").and_then(Value::as_str);
                    if reason != Some("stale_epoch") {
                        if let Some(gid) = create_row_gid(s, seq) {
                            let first = s
                                .create_retried
                                .lock()
                                .map(|mut r| r.insert(seq))
                                .unwrap_or(false);
                            if first {
                                tracing::warn!(?reason, "create Commit 거절 — 한 번 다시");
                                // 새 KeyPackage 로(#605) — 앞서 가져온 것으로 다시 봉인하면 같은 거절이 온다.
                                if let Ok(mut k) = s.row_kps.lock() {
                                    k.remove(&seq);
                                }
                                let _ = s.store.reseal(seq, "");
                                return Ok(());
                            }
                            if let Ok(mut r) = s.create_retried.lock() {
                                r.remove(&seq);
                            }
                            crate::mls_conn::drop_group(m, gid.as_bytes());
                            create_failed = true;
                        }
                    }
                }
            }
            // MLS 메시지의 epoch 가 맞지 않다(§12-11 ⓑ·남의 Commit 이 확정 전 — §4-7) — 물러섰다가 평문에서 지금 epoch 로
            // 다시 봉인한다(행은 맨 앞에 둔다). 1시간을 넘게 계속이면 그 행을 실패로.
            if t == "nack"
                && s.mls.is_some()
                && frame.get("reason").and_then(Value::as_str) == Some("stale_epoch")
                && stale_backoff(s, seq)
            {
                if let Err(e) = s.store.reseal(seq, "") {
                    tracing::warn!(error = %e, "다시 봉인 표시 실패");
                }
                // #2266 두 번째부터: 남의 확정 전 Commit(기다리면 풀림)인지 relay 가 이미 앞서 갔는지 relay epoch 로 가른다.
                let tries = s
                    .row_wait
                    .lock()
                    .ok()
                    .and_then(|w| w.get(&seq).map(|(t, _)| *t));
                if tries.is_some_and(|t| t >= 2) {
                    if let (Some(m), Some(gid)) = (s.mls.as_deref(), row_mls_gid(s, seq)) {
                        if let Some(f) = epoch_ask_frame(s, m, &gid, Some(seq)) {
                            if let Ok(mut v) = s.out_frames.lock() {
                                v.push(f);
                            }
                        }
                    }
                }
                return Ok(());
            }
            // 첨부를 묶지 못했다(F8) — 한 번은 새 예약으로 다시 올리고, 그다음은 upload_failed.
            let mut upload_failed = false;
            if t == "nack"
                && frame.get("reason").and_then(Value::as_str) == Some("blob_unavailable")
            {
                let spec = s
                    .store
                    .upload_spec(seq)
                    .ok()
                    .flatten()
                    .and_then(|x| serde_json::from_str::<crate::outbox::UploadSpec>(&x).ok());
                if let Some(mut spec) = spec {
                    if spec.attempts < 1 {
                        spec.attempts += 1;
                        let again = serde_json::to_string(&spec).unwrap_or_default();
                        if s.store.demote_to_upload(seq, &again).unwrap_or(false) {
                            return Ok(());
                        }
                    }
                    upload_failed = true;
                }
            }
            // app 으로 가는 내 op(rename·내 leave)만 — duty 로 낸 남의 leave Commit(subject 가 남)을 내 나가기로 보고 그룹을
            // 지우지 않게(#499).
            let own_group_app = (t == "ack")
                .then(|| s.store.plain_of(seq).ok().flatten())
                .flatten()
                .flatten()
                .and_then(|p| serde_json::from_str::<Value>(&p).ok())
                .filter(|p| {
                    p.get("kind").and_then(Value::as_str) == Some("group")
                        && match p.get("group_op").and_then(Value::as_str) {
                            Some("rename") => true,
                            Some("leave") => p
                                .get("subject")
                                .and_then(Value::as_str)
                                .is_none_or(|x| x == s.me_address),
                            _ => false,
                        }
                });
            if let Err(e) = s.store.remove(seq) {
                tracing::warn!(error = %e, "큐 삭제 실패");
            }
            if let Ok(mut w) = s.row_wait.lock() {
                w.remove(&seq);
            }
            if let Ok(mut k) = s.row_kps.lock() {
                k.remove(&seq);
            }
            if let (Some(p), Some(m)) = (own_group_app, s.mls.as_deref()) {
                let group_seq = frame.get("group_seq").and_then(Value::as_u64);
                let mut p = p;
                if p.get("group_op").and_then(Value::as_str) == Some("leave") {
                    p["subject"] = Value::String(s.me_address.clone());
                }
                let text = p
                    .pointer("/body/text")
                    .and_then(Value::as_str)
                    .and_then(|t| serde_json::from_str::<Value>(t).ok())
                    .and_then(|b| b.get("name").cloned())
                    .map(|n| format!("{}\n", json!({"v": 1, "meta": {"name": n}})))
                    .unwrap_or_else(|| "{\"v\":1}\n".to_owned());
                group_app_in(s, m, &p, &text, group_seq).await?;
            }
            if t == "ack" {
                if let Err(e) = s.store.mark_sent(&id, &f.to_user) {
                    tracing::warn!(error = %e, "보낸 기록 실패");
                }
                emit(s, Inbound::Ack { msg_id: id }).await?;
            } else {
                let reason = if upload_failed {
                    "upload_failed".to_owned()
                } else {
                    frame
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                let reason = if create_failed {
                    "internal".to_owned()
                } else {
                    reason
                };
                emit(
                    s,
                    Inbound::Nack {
                        msg_id: id,
                        reason,
                        until: None,
                    },
                )
                .await?;
            }
        }
        "deliver" => {
            // g025g A7-b: 이 접속의 디렉터리 전이면 서명 검사·blob 앞에서 통째로 잡아 둔다(순서 그대로, [`DIR_FIRST_WAIT`]).
            if !*dir_seen {
                waiting.push_back(Waiting {
                    message: frame.get("message").cloned().unwrap_or(Value::Null),
                    group_seq: None,
                    since: Instant::now(),
                    before_dir: Some(frame.clone()),
                });
                return Ok(());
            }
            on_deliver(s, ws, &frame, waiting, directory_requested, ack_tx).await?;
        }
        "status" => {
            let g = |k: &str| frame.get(k).and_then(Value::as_str).map(str::to_owned);
            emit(
                s,
                Inbound::Status {
                    msg_id: msg_id(),
                    state: g("state").unwrap_or_default(),
                    abort_reason: g("abort_reason"),
                    fail_reason: g("fail_reason"),
                    at: g("at").unwrap_or_default(),
                    by: g("by"),
                    agent_unavailable: frame.get("agent_unavailable") == Some(&Value::Bool(true)),
                },
            )
            .await?;
        }
        // 그룹 끔(§3b)이면 꺼진 relay 는 보내지 않지만 반신뢰 — 조직 빠짐 힌트도 쓰지 않는다(QA 🟢 #480).
        "groups" if !s.config.groups => {
            tracing::warn!("그룹 꺼짐 — groups 프레임을 버림");
        }
        // relay 가 알린 그룹 목록 — 새 기기 스스로 들어가기(§7)의 group 후보로만 쓴다. 조직 빠짐은 relay 의 org_left Commit(§12-13).
        "groups" => {
            // #845 ④-c: 들이기를 기다리는 사람 — 코어가 정해 add 한다.
            let mut reported = std::collections::BTreeSet::new();
            for it in frame
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let people: Vec<String> = it
                    .get("joining")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if let (Some(group), false) =
                    (it.get("group").and_then(Value::as_str), people.is_empty())
                {
                    reported.insert(group.to_owned());
                    let _ = s
                        .inbound
                        .send(crate::Inbound::GroupJoining {
                            group: group.to_owned(),
                            people,
                        })
                        .await;
                }
                // §7-57 덧 1: relay 가 가진 가입 표시 이름(칸이 있을 때만 — 옛 relay 는 없음).
                if let (Some(group), Some(list)) = (
                    it.get("group").and_then(Value::as_str),
                    it.get("members_display").and_then(Value::as_array),
                ) {
                    let names = list
                        .iter()
                        .filter_map(|x| {
                            Some((
                                x.get("user")?.as_str()?.to_owned(),
                                x.get("display_name")?.as_str()?.to_owned(),
                            ))
                        })
                        .collect();
                    let _ = s
                        .inbound
                        .send(crate::Inbound::GroupMemberNames {
                            group: group.to_owned(),
                            names,
                        })
                        .await;
                }
            }
            // #1977: 지난번에 들어가는 중이 있던 그룹이 이번 groups 에서 비었거나 빠졌으면 빈 목록을 낸다 — 받는 사람이 들어가기를
            // 거절해 relay 가 joining 을 걷었을 때 마지막 한 사람이 코어 화면·늦춘 들이기에 남지 않게(groups 는 늘 전체 목록).
            let cleared: Vec<String> = s
                .joining_reported
                .lock()
                .map(|mut r| {
                    let gone = r.difference(&reported).cloned().collect();
                    *r = reported;
                    gone
                })
                .unwrap_or_default();
            for group in cleared {
                let _ = s
                    .inbound
                    .send(crate::Inbound::GroupJoining {
                        group,
                        people: Vec::new(),
                    })
                    .await;
            }
            if let Ok(mut k) = s.known_groups.lock() {
                let k = k.get_or_insert_with(Default::default);
                for it in frame
                    .get("items")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(g) = it
                        .get("group")
                        .and_then(Value::as_str)
                        .and_then(crate::group_io::gid_of)
                    {
                        k.insert(g.to_owned());
                    }
                }
            }
            let now: std::collections::BTreeSet<String> = frame
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|it| {
                    it.get("group")
                        .and_then(Value::as_str)
                        .and_then(crate::group_io::gid_of)
                })
                .map(str::to_owned)
                .collect();
            if let Ok(mut j) = s.joining_sent.lock() {
                j.0 = Some(now);
            }
            if let Some(m) = s.mls.as_deref() {
                joining_update(s, m, true).await?;
            }
        }
        "directory" | "directory.update" => {
            *directory_requested = false;
            let now_ms = keys::wall_ms();
            // #1516: 내 뿌리 바뀜·이 기기 빠짐이 이 기기가 시작한 것이 아니면 내 항목을 받아들인 모습으로 얼린 프레임을 아래로
            // 흘린다(피어 표·자동 재서명·뒤늦은 증명·잎 자격·duty 가 모두 이 프레임을 본다).
            let mut released = false;
            let frame = match crate::own_hold::step(
                &s.store,
                frame.clone(),
                &s.config.user,
                s.config.keys.device_id().as_str(),
                &s.config.server_name,
                now_ms,
            ) {
                Ok((f, changed)) => {
                    if let Some(c) = changed {
                        use crate::own_hold::Changed;
                        let (held, fresh) = match c {
                            Changed::Held(h) => (Some(h), true),
                            Changed::Updated(h) => (Some(h), false),
                            Changed::Released => (None, false),
                        };
                        released = held.is_none();
                        tracing::warn!(
                            held = held.is_some(),
                            fresh,
                            "내 기기 그룹 변경 반영 {}",
                            if held.is_some() { "쥠" } else { "풂" }
                        );
                        emit(s, Inbound::OwnDevicesHeld { held, fresh }).await?;
                    }
                    f
                }
                Err(e) => {
                    // 닫힘 쪽: 판정을 못 했으면(저장 오류) 이 디렉터리는 쓰지 않는다 — 그대로 흘리면 쥔 것이 그 길로 샌다.
                    // 앞 디렉터리로 계속 가고, 다음 디렉터리에서 다시 판정한다.
                    tracing::warn!(error = %e, "내 기기 그룹 쥐기 판정 실패 — 이 디렉터리는 버린다");
                    return Ok(());
                }
            };
            match keys::learn_directory(
                &s.store,
                &frame,
                &s.config.user,
                s.config.keys.device_id().as_str(),
                &s.config.server_name,
                now_ms,
            ) {
                Ok(learned) => {
                    for l in learned {
                        match l {
                            Learned::CertTrusted(p) | Learned::CertLost(p) => {
                                emit(s, Inbound::DeviceTrust(p)).await?;
                            }
                            Learned::NewDevice(p) => {
                                emit(
                                    s,
                                    Inbound::NewDevice {
                                        user: p.user.clone(),
                                        device_id: p.device_id.clone(),
                                    },
                                )
                                .await?;
                                emit(s, Inbound::DeviceTrust(p)).await?;
                            }
                            Learned::FirstContact(p) | Learned::Revoked(p) => {
                                emit(s, Inbound::DeviceTrust(p)).await?;
                            }
                            Learned::Mismatch { user, device_id } => {
                                emit(s, Inbound::KeyMismatch { user, device_id }).await?;
                            }
                            Learned::RootChanged { user, root } => {
                                emit(s, Inbound::RootChanged { user, root }).await?;
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "디렉터리 키 저장 실패"),
            }
            // 내가 믿는 내 다른 기기 중 내 서명이 없는 것에 서명(§7a-1 자동 재서명). relay 가 같은 쌍·같은 서명은 저장·방송을
            // 건너뛰고, 방송된 디렉터리에 내 서명이 보이면 여기서 더 보내지 않는다.
            match keys::to_certify(
                &s.store,
                &frame,
                &s.config.user,
                s.config.keys.device_id().as_str(),
            ) {
                Ok(want) => {
                    for (device_id, x) in want {
                        if let Err(e) = keys::queue_certify(
                            &s.store,
                            &s.config.keys,
                            &s.config.server_name,
                            &s.config.user,
                            &device_id,
                            &x,
                        ) {
                            tracing::warn!(error = %e, device_id, "내 기기 서명 큐 실패");
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "서명할 내 기기 찾기 실패"),
            }
            late_proof_step(s, &frame).await?;
            // #1543: 증명 있는 폐기가 새로 실렸다 — 끊긴 잎 때문에 물러서 있던 다시 들기를 지금 다시 한다(그 기록만으로 열릴 수
            // 있다. `rejoin_needed` 는 남의 Commit 이 반영될 때만 오므로 여기서는 오지 않는다).
            let gained = s
                .directory
                .read()
                .is_ok_and(|old| keys::revocation_gained(&old, &frame));
            if let Ok(mut d) = s.directory.write() {
                *d = frame.clone();
            }
            // #1517: 이번 접속에서 디렉터리를 받았다 — 「산 기기 아님」 확인을 기다리던 빼기 행을 다시 본다.
            if let (Ok(mut g), Ok(mut w)) = (s.duty_guard.lock(), s.duty_wake.lock()) {
                w.extend(g.directory(frame["t"] == "directory"));
            }
            if gained {
                pull_waiting_member(s);
            }
            let held = crate::keys::device_pending(
                &frame,
                &s.config.server_name,
                &s.config.user,
                s.config.keys.device_id().as_str(),
            );
            let was_held = s
                .held_pending
                .swap(held, std::sync::atomic::Ordering::SeqCst);
            if was_held != held {
                tracing::info!(
                    held,
                    "이 기기 승인 전 — 큐 비우기 {}",
                    if held { "멈춤" } else { "다시" }
                );
            }
            s.self_wait_dir
                .store(true, std::sync::atomic::Ordering::SeqCst);
            note_own_devices(s, &frame);
            emit(s, Inbound::Directory(frame)).await?;
            // #888 막 승인됐다 — relay 는 이 연결을 곧 닫는다(error{approved}). 여기서 큐를 흘리면 닫기 직전에 보낸 답 없는
            // 프레임(session.publish 등 — 보내자마자 큐에서 뺀다)이 처리되지 않고 사라진다(client.rs unconfirmed_device_holds…
            // 10번에 2번). 흘리지 않고 곧바로 다시 붙어 새 연결에서 흘린다(물러섬 없음).
            if was_held && !held {
                return Err(End::OrgChanged);
            }
            // #1516 쥐었던 것이 풀렸다 — 쥔 동안 건너뛴 일(새 기기 들이기 duty)은 relay 가 접속마다 다시 준다. 곧바로 다시 붙는다.
            if released {
                return Err(End::OrgChanged);
            }
            // 기다리던 deliver 를 다시 본다. 이 접속의 디렉터리 전에 잡아 둔 것은 deliver 갈래를 처음부터(g025g A7-b).
            *dir_seen = true;
            let pending: Vec<Waiting> = waiting.drain(..).collect();
            for w in pending {
                if let Some(f) = w.before_dir {
                    on_deliver(s, ws, &f, waiting, directory_requested, ack_tx).await?;
                    continue;
                }
                let verdict =
                    keys::verify(&s.store, &w.message, &s.config.user, &s.config.server_name);
                note_own_send(s, &w.message, &verdict);
                match verdict {
                    Ok(Verdict::Ok) => deliver(s, ack_tx, w.message, false, w.group_seq).await?,
                    Ok(Verdict::Held) => deliver(s, ack_tx, w.message, true, w.group_seq).await?,
                    Ok(Verdict::OwnCopy) => {
                        own_copy(s, ack_tx, w.message, w.group_seq).await?;
                    }
                    Ok(Verdict::Reject(r)) => reject(s, ack_tx, w.message, r).await?,
                    Ok(Verdict::UnknownDevice(_)) => {
                        reject(s, ack_tx, w.message, RejectReason::BadSignature).await?
                    }
                    Err(e) => tracing::warn!(error = %e, "재검증 중 저장 오류"),
                }
            }
            // 멈춘 대화를 새 디렉터리로 다시 본다(§12-19) — 풀리면 다시 접속해 멈춘 동안 받지 않은 것을 받는다.
            if let Some(m) = s.mls.as_deref() {
                if redrive_stalled(s, m).await? {
                    return Err(End::AfterReady);
                }
                // 끊기가 끝나 잎 자격을 얻었으면 바로 든다(#577 §9 ① — update_check 간격을 기다리지 않는다). 폐기·recovered 뒤에도
                // relay 가 directory.update 를 보내므로 여기 한 곳이면 된다.
                due_orphan(s, m);
                due_self_start(s, m);
                let later = s
                    .rejoin_unknown
                    .lock()
                    .map(|mut u| std::mem::take(&mut *u))
                    .unwrap_or_default();
                for gid in later {
                    enqueue_rejoin(s, m, &gid);
                }
            }
        }
        "ping" => {
            if !send_text(ws, json!({"t": "pong"}).to_string()).await {
                return Err(End::AfterReady);
            }
        }
        "error" => {
            let code = frame
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default();
            tracing::warn!(code, message = ?frame.get("message"), "relay 오류");
            if code == "rate_limited" {
                return Err(End::RateLimited);
            }
            // #845: 붙은 뒤에 멈춰도(relay 가 보내고 닫음) 같은 길.
            if let Some(until) = suspended_until(&frame) {
                let _ = s
                    .inbound
                    .send(crate::Inbound::AccountSuspended {
                        until: until.clone(),
                    })
                    .await;
                return Err(End::Suspended(until));
            }
            // #845 ④: 조직이 바뀌어 relay 가 닫는다 — 오류가 아니라 새 hello·ready 로 곧바로 다시 붙는다.
            // #888 이 기기가 승인됐다 — 같은 길(곧바로 다시 붙어 전체 디렉터리를 받는다).
            if code == "org_changed" || code == "approved" {
                return Err(End::OrgChanged);
            }
            let r = frame.get("ref").and_then(Value::as_str);
            // #888 이 기기가 아직 승인 전이라 relay 가 큐 프레임을 막았다 — 빼지 않고 그대로 두고 큐를 멈춘다(승인되면 흘림).
            if code == "device_unconfirmed" {
                if let (Some(r), Some(f)) = (r, inflight.as_ref()) {
                    if r == f.msg_id {
                        *inflight = None;
                        s.held_pending
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        return Ok(());
                    }
                }
            }
            // 내 send 가 형식 오류로 거부됐다(ref = msg_id) → nack 와 같다. 다시 보내도 같은 결과라 큐에서 뺀다.
            if let (Some(r), Some(f)) = (r, inflight.as_ref()) {
                // #537: relay 가 이 send 를 처리하지 못했다(DB 등) — 형식 오류가 아니니 빼지 않고 다시 접속해 다시 보낸다.
                if r == f.msg_id && code == "internal" {
                    return Err(End::Unanswered);
                }
                if r == f.msg_id {
                    let (seq, id) = (f.seq, f.msg_id.clone());
                    *inflight = None;
                    if let Err(e) = s.store.remove(seq) {
                        tracing::warn!(error = %e, "큐 삭제 실패");
                    }
                    emit(
                        s,
                        Inbound::Nack {
                            msg_id: id,
                            reason: "protocol".into(),
                            until: None,
                        },
                    )
                    .await?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod requeued_tests {
    use super::{requeued_verdict, Requeued};
    use serde_json::json;

    fn st(members: &[&str], admins: &[&str]) -> crate::GroupState {
        crate::GroupState {
            name: "팀".into(),
            members: members.iter().map(|m| (*m).to_owned()).collect(),
            admins: admins.iter().map(|m| (*m).to_owned()).collect(),
            seq: 3,
            stale: false,
            waiting_trust: None,
            unconfirmed_changes: 0,
            history_hidden: None,
            joined_seq: 1,
        }
    }

    const A: &str = "alice@local";
    const B: &str = "bob@local";
    const C: &str = "carol@local";

    /// §12-27 ⓒ 네 갈래(설계 aa571abc): 이미 빠짐 → 안 보냄 / 관리자 해제 → 실패 / 같은 키의 더 나중 변경 → 안 보냄 /
    /// 그대로 할 수 있음 → 보냄. admin 은 목표값(asked.admin)이 이미 그 값이면 안 보냄.
    #[test]
    fn 다시_낸_변경은_지금_상태로_다시_본다() {
        let rm = json!({"op": "remove", "subject": C, "tries": 1, "orig": "X"});
        let v = |op, asked: &serde_json::Value, st: &crate::GroupState, latest| {
            requeued_verdict(op, asked, C, A, Some(st), latest, "X")
        };
        // 이미 빠짐.
        assert_eq!(
            v("remove", &rm, &st(&[A, B], &[A, B]), None),
            Requeued::Skip
        );
        // 내가 관리자가 아님·그룹에서 빠짐.
        assert_eq!(
            v("remove", &rm, &st(&[A, B, C], &[B]), None),
            Requeued::Fail
        );
        assert_eq!(v("remove", &rm, &st(&[B, C], &[B]), None), Requeued::Fail);
        assert_eq!(
            requeued_verdict("remove", &rm, C, A, None, None, "X"),
            Requeued::Fail
        );
        // 같은 키의 더 나중 변경.
        assert_eq!(
            v("remove", &rm, &st(&[A, B, C], &[A]), Some("Y")),
            Requeued::Skip
        );
        // 그대로 할 수 있음(마지막 변경이 자기 자신이어도).
        assert_eq!(
            v("remove", &rm, &st(&[A, B, C], &[A]), None),
            Requeued::Send
        );
        assert_eq!(
            v("remove", &rm, &st(&[A, B, C], &[A]), Some("X")),
            Requeued::Send
        );
        // admin: 목표값이 이미 그 값이면 안 보냄, 아니면 보냄.
        let make = json!({"op": "admin", "subject": C, "admin": true, "tries": 1, "orig": "X"});
        assert_eq!(
            v("admin", &make, &st(&[A, C], &[A, C]), None),
            Requeued::Skip
        );
        assert_eq!(v("admin", &make, &st(&[A, C], &[A]), None), Requeued::Send);
        let drop = json!({"op": "admin", "subject": C, "admin": false, "tries": 1, "orig": "X"});
        assert_eq!(v("admin", &drop, &st(&[A, C], &[A]), None), Requeued::Skip);
        assert_eq!(
            v("admin", &drop, &st(&[A, C], &[A, C]), None),
            Requeued::Send
        );
        assert_eq!(v("admin", &drop, &st(&[A, C], &[C]), None), Requeued::Fail);
    }
}

#[cfg(test)]
mod take_rejoin_tests {
    use super::{take_rejoin, RejoinResult};

    /// #645 재현: 새 기기가 external commit(epoch 2)을 보낸 뒤 다른 기기의 epoch 1 확정이 늦게 닿는다(결과 순서 뒤집힘). 그
    /// 결과는 기다림을 지우지 않고, 뒤에 온 내 epoch 2 확정이 그것을 꺼낸다.
    #[test]
    fn 늦게_닿은_앞_epoch_결과는_다시_들기_기다림을_지우지_않는다() {
        let mut r = std::collections::HashMap::new();
        r.insert("g".to_owned(), (2, [2u8; 32]));
        assert_eq!(
            take_rejoin(&mut r, "g", 1, &[1u8; 32], true),
            RejoinResult::Keep
        );
        assert_eq!(
            take_rejoin(&mut r, "x", 2, &[2u8; 32], true),
            RejoinResult::Keep,
            "다른 그룹"
        );
        assert!(r.contains_key("g"));
        assert_eq!(
            take_rejoin(&mut r, "g", 2, &[2u8; 32], true),
            RejoinResult::Mine
        );
        assert!(r.is_empty());
    }

    /// #645 설계 리뷰 🟡: 같은·높은 epoch 의 남의 확정이 오면(내 무효를 끊긴 채 놓침) 기다림을 지우고 다시 든다.
    #[test]
    fn 높은_epoch_남의_확정이면_기다림을_지우고_다시_든다() {
        for epoch in [2, 3] {
            let mut r = std::collections::HashMap::new();
            r.insert("g".to_owned(), (2, [2u8; 32]));
            assert_eq!(
                take_rejoin(&mut r, "g", epoch, &[9u8; 32], true),
                RejoinResult::Superseded((2, [2u8; 32])),
                "epoch {epoch}"
            );
            assert!(r.is_empty());
        }
        // 남의 Commit 의 무효는 내 것을 막지 않는다 — 기다림 그대로.
        let mut r = std::collections::HashMap::new();
        r.insert("g".to_owned(), (2, [2u8; 32]));
        assert_eq!(
            take_rejoin(&mut r, "g", 2, &[9u8; 32], false),
            RejoinResult::Keep
        );
        assert!(r.contains_key("g"));
    }
}

#[cfg(test)]
mod healthz_max_tests {
    use super::{remembered_max, HEALTHZ_MAX_TTL};

    /// #557: 터널 뒤 relay 의 healthz 판 max 는 주소마다 한 시간 기억한다(그 뒤 다시 본다).
    #[test]
    fn remembered_healthz_max_expires_after_ttl() {
        let t0 = std::time::Instant::now();
        let mut m = std::collections::HashMap::new();
        m.insert("wss://a.example/v1/ws".to_owned(), (t0, 8u32));
        assert_eq!(remembered_max(&m, "wss://a.example/v1/ws", t0), Some(8));
        assert_eq!(remembered_max(&m, "wss://b.example/v1/ws", t0), None);
        assert_eq!(
            remembered_max(&m, "wss://a.example/v1/ws", t0 + HEALTHZ_MAX_TTL),
            None
        );
    }
}

#[cfg(test)]
mod kp_wait_tests {
    use super::{kp_wait, KpWait, BOOT_BACKOFF, GROUP_KP_TRIES, NO_DEVICE_TRIES};
    use std::time::Duration;

    /// #605 리뷰 🔴: KeyPackage 를 끝내 못 올리는 멤버가 있으면 상한(약 3분) 뒤 실패로 끝나 outbox 맨 앞 줄을 푼다.
    #[test]
    fn 끝내_오지_않는_keypackage_는_상한_뒤_실패() {
        let mut waited = Duration::ZERO;
        let mut tries = 0;
        while kp_wait(false, false, tries) == KpWait::Again {
            // 연결 루프의 물러섬과 같은 꼴(2·4·8…60초).
            waited += Duration::from_secs(2u64.saturating_mul(1 << tries.min(5))).min(BOOT_BACKOFF);
            tries += 1;
        }
        assert_eq!(kp_wait(false, false, tries), KpWait::Fail);
        assert_eq!(tries + 1, GROUP_KP_TRIES);
        assert!(
            (Duration::from_secs(150)..=Duration::from_secs(300)).contains(&waited),
            "{waited:?}"
        );
    }

    #[test]
    fn 기기_없는_사람은_두_번_기다린_뒤_실패_모두_오면_봉인() {
        // 디렉터리가 늦게 오는 것과 가르려고 처음 두 번은 기다린다(#605 리뷰 🟡).
        assert_eq!(kp_wait(false, true, 0), KpWait::Again);
        assert_eq!(kp_wait(false, true, NO_DEVICE_TRIES - 1), KpWait::Again);
        assert_eq!(kp_wait(false, true, NO_DEVICE_TRIES), KpWait::Fail);
        assert_eq!(kp_wait(true, false, 0), KpWait::Go);
        assert_eq!(kp_wait(true, false, GROUP_KP_TRIES), KpWait::Go);
    }
}

#[cfg(test)]
mod dir_pull_tests {
    use super::{retry_pull, DIR_PULL_GAP_MS};
    use std::collections::HashMap;

    /// #725: 같은 그룹의 두 번째 Retry 부터 당기고, 그룹당 10초에 한 번. 그룹마다 따로, 수가 0 으로 되돌면
    /// 다시 두 번째부터.
    #[test]
    fn 두_번째_retry_부터_그룹당_10초에_한_번_당긴다() {
        let mut p = HashMap::new();
        assert!(!retry_pull(&mut p, "g1", 1_000), "첫 Retry 는 기다린다");
        assert!(
            retry_pull(&mut p, "g1", 7_000),
            "앞 Commit 이 무효가 된 뒤 또 Retry"
        );
        assert!(
            !retry_pull(&mut p, "g1", 8_000),
            "10초 안엔 다시 당기지 않는다"
        );
        assert!(retry_pull(&mut p, "g1", 7_000 + DIR_PULL_GAP_MS));
        // 다른 그룹은 따로 센다.
        assert!(!retry_pull(&mut p, "g2", 8_000));
        assert!(retry_pull(&mut p, "g2", 9_000));
        // Retry 아닌 처리 뒤(수 0)에는 다시 두 번째부터 — 당긴 때는 남아 10초 사이는 지킨다.
        p.get_mut("g1").unwrap().0 = 0;
        assert!(!retry_pull(&mut p, "g1", 40_000));
        assert!(retry_pull(&mut p, "g1", 41_000));
    }

    /// #725 🟡: Handshake 의 RetryDir 열쇠와 받은 메시지 헤더로 만든 열쇠가 같다(수를 되돌릴 때 같은 칸을 본다) — 26자 대화 id·
    /// 그 밖(인코딩) 둘 다.
    #[test]
    fn handshake_열쇠는_retrydir_과_같다() {
        for gid in [
            b"01JB0000000000000000000001".to_vec(),
            vec![0xff, 0x00, 0x10],
        ] {
            let m = serde_json::json!({"mls_group": crate::mls_conn::header_of(&gid)});
            assert_eq!(
                super::handshake_key(&m),
                Some(crate::mls_conn::gid_key(&gid))
            );
        }
        assert_eq!(super::handshake_key(&serde_json::json!({})), None);
    }
}

#[cfg(test)]
mod retry_wait_tests {
    use super::*;

    /// #1033: 붙어 있던 연결이 끊긴 직후 여덟 번은 2초를 넘지 않고, 그 뒤는 상한까지 두 배씩. 한 번도 못 붙었으면 처음부터 두 배씩.
    #[test]
    fn 끊긴_직후는_2초_상한() {
        let max = Duration::from_secs(30);
        let (mut b, mut n) = (Duration::from_millis(250), 0);
        let waits: Vec<_> = (0..12).map(|_| retry_wait(&mut b, &mut n, max)).collect();
        let ms: Vec<u128> = waits.iter().map(Duration::as_millis).collect();
        assert_eq!(&ms[..8], &[250, 500, 1000, 2000, 2000, 2000, 2000, 2000]);
        assert_eq!(&ms[8..], &[2000, 4000, 8000, 16000]);
        // 한 번도 붙지 못한 채(since_ready = MAX)는 늘 하던 대로.
        let (mut b, mut n) = (Duration::from_millis(250), u32::MAX);
        let ms: Vec<u128> = (0..9)
            .map(|_| retry_wait(&mut b, &mut n, max).as_millis())
            .collect();
        assert_eq!(ms, [250, 500, 1000, 2000, 4000, 8000, 16000, 30000, 30000]);
    }
}

#[cfg(test)]
mod ping_loop_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// #1033 리뷰: 쓰기가 끝나기 전에 받는 루프가 pong 을 읽어 표시를 지워도(`got_frame`) 표시가 다시 서지 않는다 — 표시는 쓰기
    /// 앞에 선다. 기한 잴 수가 없는 ping(KeyPackage 확인)은 표시를 안 세운다.
    #[tokio::test]
    async fn 쓰기보다_답이_먼저_읽혀도_답없음_표시가_안_남는다() {
        let base = std::time::Instant::now();
        let marked = Arc::new(AtomicU64::new(0));
        let marks = Arc::new(AtomicU64::new(0));
        let seen = Arc::new(AtomicU64::new(0));
        // 쓰는 도중에 답이 와 받는 루프가 표시를 지운 꼴: 소켓에 쓸 때 표시를 0 으로.
        let (m2, s2) = (marked.clone(), seen.clone());
        let sink = Box::pin(futures_util::sink::unfold((), move |(), msg: Message| {
            let (m2, s2) = (m2.clone(), s2.clone());
            async move {
                if matches!(&msg, Message::Text(t) if t.as_str() == PING_FRAME) {
                    s2.fetch_max(m2.load(Ordering::Relaxed), Ordering::Relaxed);
                    m2.store(0, Ordering::Relaxed);
                }
                Ok::<_, std::convert::Infallible>(())
            }
        }));
        let (tx, rx) = mpsc::channel(8);
        let h = tokio::spawn(write_loop(sink, rx, base, marked.clone(), marks.clone()));
        // 기한 잴 ping.
        marks.fetch_add(1, Ordering::Relaxed);
        tx.send(Message::Text(PING_FRAME.into())).await.unwrap();
        // 기한 없는 ping(KeyPackage 확인).
        tx.send(Message::Text(PING_FRAME.into())).await.unwrap();
        tx.send(Message::Close(None)).await.unwrap();
        h.await.unwrap();
        assert_ne!(
            seen.load(Ordering::Relaxed),
            0,
            "쓰기 앞에 표시가 서 있어야"
        );
        assert_eq!(
            marked.load(Ordering::Relaxed),
            0,
            "답을 받은 ping 에 표시가 남음"
        );
        assert_eq!(marks.load(Ordering::Relaxed), 0);
    }

    /// hosted 11-04 E: 루프가 `stall` 안에 돌면 ping 이 나가고, 멈추면 ping 을 멈춘다(relay 가 끊게).
    #[tokio::test]
    async fn 루프가_돌_때만_ping() {
        let (tx, mut rx) = mpsc::channel(8);
        let base = std::time::Instant::now();
        let beat = Arc::new(AtomicU64::new(0));
        let every = Duration::from_millis(40);
        let stall = Duration::from_millis(200);
        let h = tokio::spawn(ping_loop(
            tx,
            base,
            beat.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            every,
            stall,
        ));
        // 처음엔 막 돈 셈(beat 0) — ping 이 나간다.
        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert!(
            matches!(&first, Ok(Some(Message::Text(t))) if t.as_str() == PING_FRAME),
            "{first:?}"
        );
        // 루프가 멈춘 채(beat 그대로) stall 을 넘기면 더 나가지 않는다.
        tokio::time::sleep(stall + every * 2).await;
        while rx.try_recv().is_ok() {}
        let none = tokio::time::timeout(every * 4, rx.recv()).await;
        assert!(none.is_err(), "멈춘 루프인데 ping: {none:?}");
        // 다시 돌면 다시 나간다.
        beat.store(ms_since(base), Ordering::Relaxed);
        let again = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert!(matches!(again, Ok(Some(Message::Text(_)))), "{again:?}");
        h.abort();
    }
}

#[cfg(test)]
mod rejoin_if_final_tests {
    use super::rejoin_if_final;
    use crate::mls::Error;

    /// hosted 11-04 B: 서명은 맞고 MLS 바이트만 깨진 Commit 은 꼴 오류 — 확정됐으면 다시 든다. 규칙 밖·지난 epoch·멈춤은 아니다.
    #[test]
    fn 깨진_바이트는_확정_뒤_다시_든다() {
        let e = crate::mls::parse(b"\x00\x01broken").unwrap_err();
        assert!(matches!(e, Error::Codec), "{e:?}");
        assert!(rejoin_if_final(&e));
        assert!(rejoin_if_final(&Error::Mls("x".into())));
        assert!(!rejoin_if_final(&Error::Rejected("x")));
        assert!(!rejoin_if_final(&Error::Stale));
        assert!(!rejoin_if_final(&Error::Stalled("x")));
    }
}

#[cfg(test)]
mod lost_rejoin_tests {

    /// #819: 서로 다른 낸 기기 둘이면 무효 2번, 하나뿐이면 3번에 다시 든다.
    #[test]
    fn 무효_셈으로_다시_들기() {
        use super::void_rejoin;
        assert!(!void_rejoin(1, 1));
        assert!(!void_rejoin(1, 2), "한 번은 아직");
        assert!(void_rejoin(2, 2), "서로 다른 둘·2번");
        assert!(!void_rejoin(2, 1), "낸 기기 하나·2번은 아직");
        assert!(void_rejoin(3, 1), "낸 기기 하나·3번");
    }
    use super::{lost_needs_rejoin, pair_send_rejoin, start_taken_rejoins};

    /// 못 엶 보고 줄: 뒤처져 못 연 글은 다시 들 때까지 하나도 안 나가고, 든 뒤엔 새 글부터 틈을 두고 하나씩, 코어가 ack 한
    /// 것만 나간다. 보낸 쪽이 뒤처진 글은 쥐지 않는다(바로 차례). 다시 접속해 다시 받은 글은 두 번 들어가지 않는다.
    #[test]
    fn 못_엶_보고는_다시_들_때까지_쥐고_든_뒤_새_글부터_흘린다() {
        use super::{UnreadableQueue, UNREADABLE_REPORT_GAP};
        use std::time::Duration;
        use tokio::time::Instant;
        let mut q = UnreadableQueue::default();
        let t0 = Instant::now();
        let gid = vec![7u8; 4];
        for id in ["01A", "01C", "01B"] {
            q.push(id, Some(gid.clone()));
            assert!(q.acked(id), "이 줄의 글 — 지금 ack 를 내지 않는다");
        }
        q.push("01C", Some(gid.clone()));
        assert!(!q.acked("09Z"), "줄에 없는 글은 평소 ack");
        assert_eq!(q.next(t0), None, "다시 들기 전엔 보고 0");
        // 보낸 쪽이 뒤처진 글 — 쥐지 않는다. 코어 ack 전엔 안 나간다.
        q.push("00X", None);
        assert_eq!(q.next(t0), None, "코어가 저장하기 전");
        assert!(q.acked("00X"));
        assert_eq!(q.next(t0).as_deref(), Some("00X"));
        // 다른 대화의 다시 들기는 이 대화 것을 풀지 않는다.
        q.release(&[9u8; 4]);
        assert_eq!(q.next(t0 + Duration::from_secs(1)), None);
        q.release(&gid);
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(q.next(t1).as_deref(), Some("01C"), "새 글부터");
        assert_eq!(q.next(t1 + Duration::from_millis(100)), None, "틈 안");
        assert_eq!(q.next(t1 + UNREADABLE_REPORT_GAP).as_deref(), Some("01B"));
        assert_eq!(
            q.next(t1 + UNREADABLE_REPORT_GAP * 2).as_deref(),
            Some("01A")
        );
        assert_eq!(q.next(t1 + Duration::from_secs(9)), None, "다 냈다");
        assert!(q.ids.is_empty() && q.acked.is_empty() && q.held.is_empty());
    }

    /// 한 시간에 90건까지만 보고하고 나머지는 다음 시간에 낸다(relay 시간당 상한 100 아래). 다시 들기가 그만두면 쥔 것을
    /// 모두 푼다. 못 엶을 모르는 relay 면 줄에서 뺀다.
    #[test]
    fn 못_엶_보고는_한_시간_90건까지만_낸다() {
        use super::{UnreadableQueue, UNREADABLE_REPORTS_PER_HOUR, UNREADABLE_REPORT_GAP};
        use std::time::Duration;
        use tokio::time::Instant;
        let mut q = UnreadableQueue::default();
        let t0 = Instant::now();
        for i in 0..100 {
            let id = format!("01{i:03}");
            q.push(&id, Some(vec![1]));
            q.acked(&id);
        }
        q.release_all();
        let mut sent = Vec::new();
        let mut t = t0;
        for _ in 0..1000 {
            if let Some(id) = q.next(t) {
                sent.push(id);
            }
            t += UNREADABLE_REPORT_GAP;
        }
        assert_eq!(sent.len(), UNREADABLE_REPORTS_PER_HOUR);
        assert_eq!(sent.first().map(String::as_str), Some("01099"), "새 글부터");
        assert_eq!(q.ready.len(), 10, "남은 것은 계속 줄에");
        // 한 시간이 지나면 나머지.
        let later = t0 + Duration::from_secs(3600) + UNREADABLE_REPORT_GAP;
        assert_eq!(q.next(later).as_deref(), Some("01009"));
        q.forget("01008");
        assert!(!q.acked("01008"), "뺀 글은 평소 ack");
        assert_eq!(q.ready.len(), 8);
    }

    /// §1-10 ①②: 그룹 없음 → 청함. 글 epoch 가 크고 미뤄 둔 Commit 없음 → 청함, 있으면 안 함(그것부터). 같거나 작거나 모르면 안 함.
    #[test]
    fn 못_연_글로_다시_들기를_청하는_때() {
        assert!(lost_needs_rejoin(None, Some(3), false));
        assert!(lost_needs_rejoin(None, None, false));
        assert!(lost_needs_rejoin(Some(3), Some(5), false));
        assert!(
            !lost_needs_rejoin(Some(3), Some(5), true),
            "미뤄 둔 Commit 이 먼저"
        );
        assert!(!lost_needs_rejoin(Some(5), Some(5), false), "같은 epoch");
        assert!(
            !lost_needs_rejoin(Some(5), Some(3), false),
            "보낸 쪽 뒤처짐"
        );
        assert!(!lost_needs_rejoin(Some(5), None, false));
    }

    /// §1-10 ③: 그룹 없는 1:1 보내기 — 시작이 epoch_taken 이면 전에 쓰던 대화일 때만 바로 다시 듦(처음이면 Welcome 기다림),
    /// Welcome 기다림이 끝나면 청함, 다시 들기 행을 기다리는 물러섬이면 다시 물러섬, 그 밖은 평소 시작.
    #[test]
    fn 그룹_없는_1대1_보내기는_다시_든_뒤() {
        assert!(start_taken_rejoins(true, true));
        assert!(
            !start_taken_rejoins(true, false),
            "처음 만나는 대화 — 동시 시작 경합"
        );
        assert!(
            !start_taken_rejoins(false, true),
            "그 사이 Welcome 으로 들어감"
        );
        assert_eq!(pair_send_rejoin(true, false), Some(true));
        assert_eq!(pair_send_rejoin(false, true), Some(false));
        assert_eq!(pair_send_rejoin(false, false), None);
    }
}

#[cfg(test)]
mod internal_for_tests {
    use super::*;

    #[test]
    fn 걸린_관리_요청과_같은_종류의_internal_만_그_요청의_실패다() {
        let revoke = Control::RevokeDevice {
            device_id: "k1_x".into(),
            proof: None,
        };
        let err = |m: &str| json!({"t": "error", "code": "internal", "message": m});
        assert!(internal_for(&revoke, &err("device.revoke")));
        // revoke 를 기다리는 중 다른 프레임의 내부 오류 — 영향 없음.
        assert!(!internal_for(&revoke, &err("internal")));
        assert!(!internal_for(&revoke, &err("groups.list")));
        assert!(!internal_for(
            &revoke,
            &json!({"t": "error", "code": "internal"})
        ));
        assert!(internal_for(
            &Control::OrgRename("a".into()),
            &err("org.update")
        ));
    }
}

#[cfg(test)]
mod joined_backoff_tests {
    use super::*;

    /// #839 고침 2: Welcome 으로 생긴 1:1 그룹의 대화로 가는 send 행만 당긴다 — 그룹 글·task·다른 대화·물러섬 아닌 단계는 그대로.
    #[test]
    fn welcome_으로_생긴_1대1_의_send_행만_당긴다() {
        let joined: std::collections::HashSet<Vec<u8>> =
            [crate::mls_conn::conv("bob", "alice").gid]
                .into_iter()
                .collect();
        let rows: std::collections::HashMap<i64, (Value, &str)> = [
            (1, (json!({"kind": "chat"}), "alice@local")),
            (2, (json!({"kind": "group"}), "alice@local")),
            (3, (json!({"kind": TASK_KIND}), "alice@local")),
            (4, (json!({"kind": "chat"}), "carol@local")),
            (5, (json!({"kind": "chat"}), "alice@local")),
        ]
        .into_iter()
        .collect();
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let backoff = |seq| Boot::Backoff {
            seq,
            until: later,
            tries: 0,
            limited: None,
        };
        let mut boot = Some(backoff(1));
        let mut parked: std::collections::HashMap<i64, Boot> = [
            (2, backoff(2)),
            (3, backoff(3)),
            (4, backoff(4)),
            (
                5,
                Boot::Claiming {
                    seq: 5,
                    since: now,
                    add_only: false,
                    tries: 0,
                },
            ),
        ]
        .into_iter()
        .collect();
        pull_backoffs(&mut boot, &mut parked, now, |seq| {
            rows.get(&seq)
                .is_some_and(|(p, to)| joined_send_row("bob", p, to, &joined))
        });
        let until = |b: &Boot| match b {
            Boot::Backoff { until, .. } => Some(*until),
            _ => None,
        };
        assert_eq!(
            until(boot.as_ref().unwrap()),
            Some(now),
            "1:1 send 행은 당김"
        );
        for q in [2, 3, 4] {
            assert_eq!(until(&parked[&q]), Some(later), "행 {q} 는 그대로");
        }
        assert!(
            matches!(parked[&5], Boot::Claiming { .. }),
            "물러섬 아닌 단계는 그대로"
        );
    }
}

#[cfg(test)]
mod ref_less_answer_tests {
    use super::{ref_less_answer, Control, ControlAnswer};
    use serde_json::json;

    /// #888: ref 없는 device_unconfirmed 는 관리자 동작에만 답 — push_register 는 제 답(ref)만 기다린다.
    #[test]
    fn device_unconfirmed_는_관리자_요청에만_답() {
        let f = json!({"t": "error", "code": "device_unconfirmed"});
        let code = Some("device_unconfirmed");
        assert_eq!(
            ref_less_answer(code, Some(&Control::OrgRename("새 이름".into())), &f),
            Some(ControlAnswer::DeviceUnconfirmed)
        );
        assert_eq!(
            ref_less_answer(code, Some(&Control::MemberRemove("kim@x".into())), &f),
            Some(ControlAnswer::DeviceUnconfirmed)
        );
        let push = Control::PushRegister {
            req: "r1".into(),
            platform: "ios",
            env: "production",
            token: "t".into(),
            app_id: "a".into(),
            off: None,
        };
        assert_eq!(
            ref_less_answer(code, Some(&push), &f),
            None,
            "push_register 는 제 ref 답만"
        );
        assert_eq!(ref_less_answer(code, Some(&Control::Recover), &f), None);
        // relay admin_frame 과 같은 목록(+ device.revoke): invite.create·org.join·org.create 도 답.
        assert_eq!(
            ref_less_answer(code, Some(&Control::InviteCreate(None)), &f),
            Some(ControlAnswer::DeviceUnconfirmed)
        );
        let join = Control::Link {
            frame: json!({"t": "org.join", "req": "q1", "code": "c"}),
            req: Some("q1".into()),
        };
        assert_eq!(
            ref_less_answer(code, Some(&join), &f),
            Some(ControlAnswer::DeviceUnconfirmed)
        );
        let link = Control::Link {
            frame: json!({"t": "link.request", "req": "q2"}),
            req: Some("q2".into()),
        };
        assert_eq!(
            ref_less_answer(code, Some(&link), &f),
            None,
            "연락 요청은 제 ref 답만"
        );
        assert_eq!(ref_less_answer(code, None, &f), None);
    }

    /// #909: 승인 전 기기의 server.status 는 relay 가 ref 없는 device_unconfirmed 로 바로 거절한다 — 걸린 것이 server.status 면
    /// 그 답으로 끝나고(시간 초과까지 기다리지 않음), 같은 거절이 push_register 에는 붙지 않는다.
    #[test]
    fn device_unconfirmed_는_server_status_에_답하고_push_register_엔_안_붙는다() {
        let f = json!({"t": "error", "code": "device_unconfirmed"});
        let code = Some("device_unconfirmed");
        assert_eq!(
            ref_less_answer(code, Some(&Control::ServerStatus), &f),
            Some(ControlAnswer::DeviceUnconfirmed)
        );
        let push = Control::PushRegister {
            req: "r1".into(),
            platform: "ios",
            env: "production",
            token: "t".into(),
            app_id: "a".into(),
            off: None,
        };
        assert_eq!(ref_less_answer(code, Some(&push), &f), None);
    }
}

#[cfg(test)]
mod push_live_frame_tests {
    use super::Control;
    use serde_json::json;

    /// #882: push.live 는 늘 지금 상태 전부 — 없는 토큰은 칸을 빼서 보낸다(relay 가 지움).
    #[test]
    fn 현황_받기_프레임은_있는_칸만() {
        let full = Control::PushLive {
            req: "live1".into(),
            on: true,
            start_token: Some("ab".into()),
            activity: Some(("cd".into(), "2026-11-11T03:00:00Z".into())),
            items: false,
            waits: false,
            dialog: false,
        };
        assert_eq!(
            full.frame(),
            json!({"t": "push.live", "req": "live1", "on": true, "start_token": "ab",
                   "activity": {"token": "cd", "started": "2026-11-11T03:00:00Z"}})
        );
        let off = Control::PushLive {
            req: "live2".into(),
            on: false,
            start_token: None,
            activity: None,
            items: false,
            waits: false,
            dialog: false,
        };
        assert_eq!(
            off.frame(),
            json!({"t": "push.live", "req": "live2", "on": false})
        );
        // #1749 waits 는 참일 때만 싣는다.
        let waits = Control::PushLive {
            req: "live3".into(),
            on: true,
            start_token: None,
            activity: None,
            items: true,
            waits: true,
            dialog: false,
        };
        assert_eq!(
            waits.frame(),
            json!({"t": "push.live", "req": "live3", "on": true, "items": true, "waits": true})
        );
        // #2325 dialog 도 참일 때만.
        let dialog = Control::PushLive {
            req: "live4".into(),
            on: true,
            start_token: None,
            activity: None,
            items: true,
            waits: true,
            dialog: true,
        };
        assert_eq!(
            dialog.frame(),
            json!({"t": "push.live", "req": "live4", "on": true, "items": true, "waits": true, "dialog": true})
        );
    }
}

#[cfg(test)]
mod version_gate_tests {
    use super::{os_known, relay_too_old};
    use crate::DEVICE_OS_PROTOCOL as V15;

    /// 설계(device os): 휴대폰(요구 판 15)은 판 14 relay 에 붙지 않고, 판을 모르면 막지 않는다. os 는 기능 헤더 또는 판 15.
    #[test]
    fn 판_14_는_거절_판_15_는_헤더가_없어도_os() {
        // 판 14 → 거절.
        assert!(relay_too_old(Some(V15), Some(V15 - 1)));
        // 판 15 + 헤더 없음(터널이 지움) → 붙고 os 실림.
        assert!(!relay_too_old(Some(V15), Some(V15)));
        assert!(os_known(false, Some(V15)));
        // 판 15 + 헤더 있음 → 붙고 os 실림.
        assert!(os_known(true, Some(V15)));
        // 판을 모름 → 막지 않음, os 는 헤더가 있을 때만.
        assert!(!relay_too_old(Some(V15), None));
        assert!(!os_known(false, None));
        assert!(os_known(true, None));
        // 요구 판이 없는 클라이언트(데스크톱)는 판으로 막지 않는다. 옛 relay·헤더 없음엔 os 를 싣지 않는다.
        assert!(!relay_too_old(None, Some(1)));
        assert!(!os_known(false, Some(V15 - 1)));
    }
}

#[cfg(test)]
mod hello_flags_tests {
    use super::*;

    #[test]
    fn 끊긴_사이_승인_기다림은_2분_안의_것_하나만() {
        let now = Instant::now();
        let stream = || OwnOut::Paced;
        assert!(late_alert(vec![stream(), OwnOut::Alert(now)], now), "하나");
        // 사용량 알림은 끊긴 사이 것을 다시 보내지 않고, 종류를 모르는 relay 엔 아예 안 보낸다. 카드 알림은 늘 종류 없이.
        assert!(!late_alert(vec![OwnOut::UsageAlert], now));
        assert!(!late_alert(vec![OwnOut::Live(OwnLive::default())], now));
        // 현황 프레임: 수는 999 까지, oldest 는 처리 중이 있을 때만.
        let live = |l: &OwnLive| -> serde_json::Value {
            serde_json::from_str(&own_live_frame(l, true, false, false)).unwrap_or_default()
        };
        assert_eq!(
            live(&OwnLive {
                busy: 2,
                approval: 5000,
                question: 0,
                oldest: Some("2026-11-10T01:02:03Z".into()),
                ..OwnLive::default()
            }),
            json!({"t": "own_live", "busy": 2, "approval": 999, "question": 0, "oldest": "2026-11-10T01:02:03Z"})
        );
        assert_eq!(
            live(&OwnLive {
                oldest: Some("2026-11-10T01:02:03Z".into()),
                ..OwnLive::default()
            }),
            json!({"t": "own_live", "busy": 0, "approval": 0, "question": 0})
        );
        // #1104 줄: relay 가 own_live_items 를 알 때만, 앞 6 줄.
        let row = |n: usize| OwnLiveItem {
            id: format!("{n:08x}"),
            st: "busy",
            since: (n == 0).then(|| "2026-11-10T01:02:03Z".to_owned()),
        };
        let l = OwnLive {
            busy: 7,
            items: (0..7).map(row).collect(),
            ..OwnLive::default()
        };
        let f = live(&l);
        assert_eq!(f["items"].as_array().map(Vec::len), Some(6), "{f}");
        assert_eq!(
            f["items"][0],
            json!({"id": "00000000", "st": "busy", "since": "2026-11-10T01:02:03Z"})
        );
        assert_eq!(f["items"][1], json!({"id": "00000001", "st": "busy"}));
        let old: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, false, false, false)).unwrap_or_default();
        assert!(old.get("items").is_none(), "{old}");
        // #1749 맥에서만 답하는 기다림 둘: relay 가 own_live_waits 를 알면 다섯 상태로(차례 approval → question → trust →
        // start → busy), 모르면 승인 기다림으로 접는다 — 접은 프레임은 이 기능 전의 맥이 내던 것과 같다(접은 뒤에 차례·자르기).
        let it = |n: usize, st: &'static str| OwnLiveItem {
            id: format!("{n:08x}"),
            st,
            since: None,
        };
        let l = OwnLive {
            busy: 2,
            approval: 1,
            question: 1,
            trust: 2,
            start: 1,
            dialog: 0,
            oldest: None,
            // 코어가 주는 차례: 기다리는 것(세션 순) → 처리 중.
            items: vec![
                it(1, "trust"),
                it(2, "question"),
                it(3, "approval"),
                it(4, "start"),
                it(5, "trust"),
                it(6, "busy"),
                it(7, "busy"),
            ],
        };
        let sts = |f: &serde_json::Value| -> Vec<(String, String)> {
            f["items"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    (
                        r["id"].as_str().unwrap_or_default()[7..].to_owned(),
                        r["st"].as_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect()
        };
        let pair = |a: &[(&str, &str)]| -> Vec<(String, String)> {
            a.iter()
                .map(|(i, s)| ((*i).to_owned(), (*s).to_owned()))
                .collect()
        };
        let new: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, true, true, true)).unwrap_or_default();
        assert_eq!(
            (&new["approval"], &new["trust"], &new["start"]),
            (&json!(1), &json!(2), &json!(1)),
            "{new}"
        );
        assert_eq!(
            sts(&new),
            pair(&[
                ("3", "approval"),
                ("2", "question"),
                ("1", "trust"),
                ("5", "trust"),
                ("4", "start"),
                ("6", "busy")
            ])
        );
        let folded: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, true, false, true)).unwrap_or_default();
        assert_eq!(folded["approval"], json!(4), "{folded}");
        assert!(folded.get("trust").is_none() && folded.get("start").is_none());
        // 옛 맥의 꼴: 승인 기다림(둘 포함, 세션 순) → 질문 → 처리 중, 앞 6.
        assert_eq!(
            sts(&folded),
            pair(&[
                ("1", "approval"),
                ("3", "approval"),
                ("4", "approval"),
                ("5", "approval"),
                ("2", "question"),
                ("6", "busy")
            ])
        );
        // #2325 차례 표는 relay `ItemSt::ORDER` 와 같은 글줄(relay 시험 item_order_is_wire_order).
        assert_eq!(
            OWN_LIVE_ST_ORDER,
            ["approval", "question", "dialog", "trust", "start", "busy"]
        );
        // #2325 작업 화면 창 기다림: relay 가 own_live_dialog 를 알면 질문 바로 뒤 자기 상태로, 모르면 질문으로 접는다(접은 뒤
        // 차례·자르기, 합 같음). waits 와 따로 접힌다.
        let l = OwnLive {
            busy: 1,
            question: 1,
            dialog: 2,
            trust: 1,
            items: vec![
                it(1, "trust"),
                it(2, "dialog"),
                it(3, "question"),
                it(4, "dialog"),
                it(5, "busy"),
            ],
            ..OwnLive::default()
        };
        let new: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, true, true, true)).unwrap_or_default();
        assert_eq!(
            (&new["question"], &new["dialog"]),
            (&json!(1), &json!(2)),
            "{new}"
        );
        assert_eq!(
            sts(&new),
            pair(&[
                ("3", "question"),
                ("2", "dialog"),
                ("4", "dialog"),
                ("1", "trust"),
                ("5", "busy")
            ])
        );
        let old: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, true, true, false)).unwrap_or_default();
        assert_eq!(old["question"], json!(3), "{old}");
        assert!(!old.to_string().contains("dialog"), "{old}");
        assert_eq!(
            sts(&old),
            pair(&[
                ("2", "question"),
                ("3", "question"),
                ("4", "question"),
                ("1", "trust"),
                ("5", "busy")
            ])
        );
        let both: serde_json::Value =
            serde_json::from_str(&own_live_frame(&l, true, false, false)).unwrap_or_default();
        assert_eq!(
            (&both["approval"], &both["question"]),
            (&json!(1), &json!(3)),
            "{both}"
        );
        assert_eq!(own_alert_frame(true, false), None);
        // #1249: trouble 은 쥔 것이 있고 relay 가 own·own_alert_trouble 을 다 알 때만 — 낸 뒤·모르는 relay 면 쥔 것을 내린다.
        let pending = std::sync::atomic::AtomicBool::new(false);
        assert_eq!(trouble_frame(&pending, true, true), None);
        // #2137: undelivered 도 같은 규칙 — 쥔 것이 있고 relay 가 own·own_alert_undelivered 를 다 알 때만, 한 번.
        let held = std::sync::atomic::AtomicBool::new(true);
        assert_eq!(undelivered_frame(&held, true, false), None);
        assert!(!held.load(std::sync::atomic::Ordering::SeqCst));
        held.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &undelivered_frame(&held, true, true).unwrap_or_default()
            )
            .unwrap_or_default(),
            json!({"t": "own_alert", "kind": "undelivered"})
        );
        assert_eq!(undelivered_frame(&held, true, true), None);
        // #2338: waiting 도 같은 규칙 — 쥔 것이 있고 relay 가 own·own_alert_waiting 을 다 알 때만, 한 번.
        held.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(waiting_frame(&held, true, false), None);
        assert!(!held.load(std::sync::atomic::Ordering::SeqCst));
        held.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &waiting_frame(&held, true, true).unwrap_or_default()
            )
            .unwrap_or_default(),
            json!({"t": "own_alert", "kind": "waiting"})
        );
        assert_eq!(waiting_frame(&held, true, true), None);
        // #2450 ⑤: mac_back 두 종류도 같은 규칙 — 표시 하나(own_alert_mac_back), 종류 글자만 다르다.
        for kind in ["mac_back_sent", "mac_back_launch"] {
            held.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(mac_back_frame(&held, true, false, kind), None);
            assert!(!held.load(std::sync::atomic::Ordering::SeqCst));
            held.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    &mac_back_frame(&held, true, true, kind).unwrap_or_default()
                )
                .unwrap_or_default(),
                json!({"t": "own_alert", "kind": kind})
            );
            assert_eq!(mac_back_frame(&held, true, true, kind), None);
        }
        for (own, trouble) in [(true, false), (false, true)] {
            pending.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(trouble_frame(&pending, own, trouble), None);
            assert!(!pending.load(std::sync::atomic::Ordering::SeqCst));
        }
        pending.store(true, std::sync::atomic::Ordering::SeqCst);
        let f = trouble_frame(&pending, true, true).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&f).unwrap_or_default(),
            json!({"t": "own_alert", "kind": "trouble"})
        );
        assert_eq!(trouble_frame(&pending, true, true), None);
        let v = |f: Option<String>| -> serde_json::Value {
            serde_json::from_str(&f.unwrap_or_default()).unwrap_or_default()
        };
        assert_eq!(
            v(own_alert_frame(true, true)),
            json!({"t": "own_alert", "kind": "usage"})
        );
        for kinds in [false, true] {
            assert_eq!(v(own_alert_frame(false, kinds)), json!({"t": "own_alert"}));
        }
        assert!(
            late_alert(
                vec![
                    OwnOut::Alert(now - Duration::from_secs(500)),
                    OwnOut::Alert(now - Duration::from_secs(10))
                ],
                now
            ),
            "둘이면 늦은 것 기준으로 하나"
        );
        assert!(
            !late_alert(vec![OwnOut::Alert(now - Duration::from_secs(121))], now),
            "2분 넘음"
        );
        assert!(!late_alert(vec![stream()], now), "흘림만");
    }

    /// hello.v = min(내 판, relay 가 알린 가장 높은 판) — 판을 올린 앱이 옛 relay 에 붙어도 막히지 않는다. 알리지 않으면 내 판.
    #[test]
    fn hello_v_는_relay_가_받는_가장_높은_판을_넘지_않는다() {
        assert_eq!(hello_v(16, Some(15)), 15);
        assert_eq!(hello_v(15, Some(16)), 15);
        assert_eq!(hello_v(16, Some(16)), 16);
        assert_eq!(hello_v(16, None), 16);
    }

    /// #888: 헤더 없이 16 으로 보낸 hello 가 max 15 로 거절되면 15 로 한 번 다시 — 이미 15 였거나 받는 판 밖이면 아니다.
    #[test]
    fn version_unsupported_의_max_로_한_번만_내려_붙는다() {
        let min = lodelai_protocol::PROTOCOL_MIN;
        assert!(step_down_to(16, None, 15));
        assert!(!step_down_to(16, Some(15), 15), "이미 15 로 보냈다");
        assert!(!step_down_to(16, None, 16), "내 판보다 낮지 않다");
        assert!(!step_down_to(16, None, min - 1), "받는 판 밖");
        assert!(step_down_to(16, None, min));
    }

    /// 기능 표시가 없는 옛 relay 엔 hello 덧칸(own·look)을 싣지 않는다 — 옛 relay 는 모르는 칸을 거절한다(#872·#874).
    #[test]
    fn 기능_표시가_없는_옛_relay_엔_own_look_을_싣지_않는다() {
        let features = Some("groups,device_name");
        let flags = HelloFlags {
            no_duty: false,
            own: own_known(crate::blobio::own_control_of(features), Some(15)),
            own_files: false,
            own_read: false,
            look: own_known(crate::blobio::look_of(features), Some(15)),
            contacts: own_known(crate::blobio::contacts_of(features), Some(15)),
            org_move: false,
            org_leave: false,
            member_remove_keeps: false,
            org_create_code: false,
            org_color: false,
            lists: false,
            link_unblock: false,
            group_invite_cancel: false,
            push_wake: false,
            link_block: false,
            late_proof: false,
            backlog_done: false,
            report: false,
            org_external: false,
            org_external_preview: false,
            mutes: own_known(crate::blobio::mutes_of(features), Some(15)),
            push_prefs: crate::blobio::push_prefs_of(features),
            push: crate::blobio::feature_of(features, "push"),
            alert_kinds: crate::blobio::own_alert_kinds_of(features),
            alert_trouble: crate::blobio::feature_of(features, "own_alert_trouble"),
            own_trouble: false,
            alert_undelivered: crate::blobio::feature_of(features, "own_alert_undelivered"),
            own_undelivered: false,
            alert_waiting: crate::blobio::feature_of(features, "own_alert_waiting"),
            own_waiting: false,
            alert_mac_back: crate::blobio::feature_of(features, "own_alert_mac_back"),
            own_mac_back: false,
            live: crate::blobio::own_live_of(features),
            live_items: crate::blobio::feature_of(features, "own_live_items"),
            live_waits: crate::blobio::feature_of(features, "own_live_waits"),
            live_dialog: crate::blobio::feature_of(features, "own_live_dialog"),
            pins: crate::blobio::pins_of(features),
            away: crate::blobio::away_of(features),
            next_turn: crate::blobio::next_turn_of(features),
            push_token: crate::blobio::feature_of(features, "push_token"),
            history: crate::blobio::history_transfer_of(features),
            relay_max: Some(15),
        };
        let h = hello_frame(15, "k1_x", "me", flags);
        assert!(
            h.get("own").is_none()
                && h.get("look").is_none()
                && h.get("contacts").is_none()
                && h.get("mutes").is_none()
                && h.get("away").is_none()
                && h.get("next_turn").is_none(),
            "{h}"
        );
        assert!(hello_frame(15, "k1_x", "me", HelloFlags::default())
            .as_object()
            .is_some_and(|o| o.len() == 4));

        let features =
            Some("groups, own_control,look,contacts,org_move,mutes,push_prefs,pins,away,next_turn");
        let flags = HelloFlags {
            no_duty: false,
            own: own_known(crate::blobio::own_control_of(features), Some(15)),
            own_files: false,
            own_read: false,
            look: crate::blobio::look_of(features),
            contacts: crate::blobio::contacts_of(features),
            org_move: crate::blobio::org_move_of(features),
            org_leave: crate::blobio::org_leave_of(features),
            member_remove_keeps: crate::blobio::feature_of(features, "member_remove_keeps"),
            org_create_code: false,
            org_color: crate::blobio::org_color_of(features),
            lists: crate::blobio::feature_of(features, "lists"),
            late_proof: crate::blobio::feature_of(features, "late_revoke_proof"),
            backlog_done: crate::blobio::feature_of(features, "backlog_done"),
            link_unblock: crate::blobio::feature_of(features, "link_unblock"),
            group_invite_cancel: crate::blobio::feature_of(features, "group_invite_cancel"),
            push_wake: crate::blobio::feature_of(features, "push_wake"),
            link_block: crate::blobio::feature_of(features, "link_block"),
            report: crate::blobio::feature_of(features, "report"),
            org_external: crate::blobio::feature_of(features, "org_external"),
            org_external_preview: crate::blobio::feature_of(features, "org_external_preview"),
            mutes: crate::blobio::mutes_of(features),
            push_prefs: crate::blobio::push_prefs_of(features),
            push: crate::blobio::feature_of(features, "push"),
            alert_kinds: crate::blobio::own_alert_kinds_of(features),
            alert_trouble: crate::blobio::feature_of(features, "own_alert_trouble"),
            own_trouble: false,
            alert_undelivered: crate::blobio::feature_of(features, "own_alert_undelivered"),
            own_undelivered: false,
            alert_waiting: crate::blobio::feature_of(features, "own_alert_waiting"),
            own_waiting: false,
            alert_mac_back: crate::blobio::feature_of(features, "own_alert_mac_back"),
            own_mac_back: false,
            live: crate::blobio::own_live_of(features),
            live_items: crate::blobio::feature_of(features, "own_live_items"),
            live_waits: crate::blobio::feature_of(features, "own_live_waits"),
            live_dialog: crate::blobio::feature_of(features, "own_live_dialog"),
            pins: crate::blobio::pins_of(features),
            away: crate::blobio::away_of(features),
            next_turn: crate::blobio::next_turn_of(features),
            push_token: crate::blobio::feature_of(features, "push_token"),
            history: crate::blobio::history_transfer_of(features),
            relay_max: Some(15),
        };
        // §7-46 org_move 는 기능 표시만 — hello 에 싣지 않는다.
        assert!(flags.org_move && !crate::blobio::org_move_of(Some("contacts")));
        assert!(hello_frame(15, "k1_x", "me", flags)
            .get("org_move")
            .is_none());
        // #1550 org_create_code 도 기능 표시만 — hello 에 싣지 않는다.
        assert!(crate::blobio::feature_of(
            Some("look,org_create_code"),
            "org_create_code"
        ));
        assert!(hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                org_create_code: true,
                ..flags
            }
        )
        .get("org_create_code")
        .is_none());
        let h = hello_frame(15, "k1_x", "me", flags);
        assert_eq!(
            (
                h["own"].clone(),
                h["look"].clone(),
                h["contacts"].clone(),
                h["mutes"].clone()
            ),
            (json!(true), json!(true), json!(true), json!(true))
        );
        // push_prefs 는 hello 칸이 아니다(push.register.off 를 실어도 되나만).
        assert!(h.get("push_prefs").is_none(), "{h}");
        // #880 pins 는 hello 칸(디렉터리 pins 를 아는 연결).
        assert_eq!(h["pins"], json!(true), "{h}");
        // #2229 push_token 은 relay 가 기능 표시 `push_token` 을 알릴 때만 싣는다(옛 relay 는 모르는 칸을 거절).
        assert!(h.get("push_token").is_none(), "{h}");
        let h = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                push_token: crate::blobio::feature_of(
                    Some("push,push_multi,push_token"),
                    "push_token",
                ),
                ..flags
            },
        );
        assert_eq!(h["push_token"], json!(true), "{h}");
        // #1479 late_proof 는 relay 가 기능 표시 `late_revoke_proof` 를 알릴 때만 싣는다(옛 relay 는 모르는 칸을 거절).
        for on in [true, false] {
            let f = HelloFlags {
                late_proof: on,
                ..flags
            };
            let h = hello_frame(15, "k1_x", "me", f);
            assert_eq!(h.get("late_proof").is_some(), on, "{h}");
        }
        // #1546 backlog_done 도 relay 가 기능 표시를 알릴 때만.
        for on in [true, false] {
            let f = HelloFlags {
                backlog_done: on,
                ..flags
            };
            let h = hello_frame(15, "k1_x", "me", f);
            assert_eq!(h.get("backlog_done").is_some(), on, "{h}");
        }
        // #870 away 도 hello 칸 — 기능 표시가 없으면 싣지 않는다(옛 relay 는 모르는 칸을 거절).
        assert_eq!(h["away"], json!(true), "{h}");
        // #961 next_turn 도 hello 칸 — 기능 표시가 있을 때만(옛 relay 는 모르는 칸을 거절).
        assert_eq!(h["next_turn"], json!(true), "{h}");
        // #1249 own_trouble 은 켤 때만 hello 칸(옛 relay 는 모르는 칸을 거절) — 휴대폰이 문구를 알고 relay 가 알릴 때.
        assert!(h.get("own_trouble").is_none(), "{h}");
        let t = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                own_trouble: true,
                ..flags
            },
        );
        assert_eq!(t["own_trouble"], json!(true), "{t}");
        // #2137 own_undelivered 도 켤 때만 hello 칸.
        assert!(t.get("own_undelivered").is_none(), "{t}");
        let u = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                own_undelivered: true,
                ..flags
            },
        );
        assert_eq!(u["own_undelivered"], json!(true), "{u}");
        // #2338 own_waiting 도 켤 때만 hello 칸.
        assert!(t.get("own_waiting").is_none(), "{t}");
        let w = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                own_waiting: true,
                ..flags
            },
        );
        assert_eq!(w["own_waiting"], json!(true), "{w}");
        // #2450 ⑤ own_mac_back 도 켤 때만 hello 칸.
        assert!(t.get("own_mac_back").is_none(), "{t}");
        let m = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                own_mac_back: true,
                ..flags
            },
        );
        assert_eq!(m["own_mac_back"], json!(true), "{m}");
        // #2593 own_read 도 켤 때만 hello 칸.
        assert!(t.get("own_read").is_none(), "{t}");
        let r = hello_frame(
            15,
            "k1_x",
            "me",
            HelloFlags {
                own_read: true,
                ..flags
            },
        );
        assert_eq!(r["own_read"], json!(true), "{r}");
        // 판 상한만으로도 own 을 안다(기능 표시를 지운 터널 뒤).
        let max = u32::try_from(lodelai_protocol::constants::OWN_CONTROL_PROTOCOL).unwrap();
        assert!(
            own_known(false, Some(max))
                && !own_known(false, Some(max - 1))
                && !own_known(false, None)
        );
        assert!(
            !crate::blobio::look_of(Some("looks,own_control")) && !crate::blobio::look_of(None)
        );
    }
}

#[cfg(test)]
mod own_group_request_tests {
    use super::*;
    use crate::outbox::{Peer, Trust};

    fn request(from_device: &str) -> Value {
        json!({
            "kind": "request",
            "from": {"address": "alice@local", "device_id": from_device},
            "to": {"address": "bob@local/ra"},
            "group": "+0123456789abcdefghijklmnop@local",
        })
    }

    fn peer(store: &Store, device_id: &str, user: &str, trust: Trust) {
        store
            .add_peer(&Peer {
                device_id: device_id.into(),
                user: user.into(),
                ed25519: String::new(),
                x25519: String::new(),
                trust,
                first_contact: false,
            })
            .unwrap();
    }

    /// #1226 리뷰 🟢: 내 기기가 서명한 그룹 요청만 '내가 보낸 것'으로 적는다 — 폐기된 내 기기·남의 기기·그룹 밖·요청 아닌 것은 아님.
    #[test]
    fn 폐기_안_된_내_기기가_보낸_그룹_요청만_내_것이다() {
        let store = Store::memory().unwrap();
        peer(&store, "k1_a2", "alice", Trust::Trusted);
        peer(&store, "k1_old", "alice", Trust::Revoked);
        peer(&store, "k1_b", "bob", Trust::Trusted);
        assert!(own_group_request(&store, "alice", &request("k1_a2")));
        assert!(!own_group_request(&store, "alice", &request("k1_old")));
        // 남의 기기가 내 주소를 꾸며도 기기 주인이 달라 아님.
        assert!(!own_group_request(&store, "alice", &request("k1_b")));
        // 모르는 기기.
        assert!(!own_group_request(&store, "alice", &request("k1_x")));
        let mut no_group = request("k1_a2");
        no_group.as_object_mut().unwrap().remove("group");
        assert!(!own_group_request(&store, "alice", &no_group));
        let mut chat = request("k1_a2");
        chat["kind"] = json!("chat");
        assert!(!own_group_request(&store, "alice", &chat));
    }
}

/// #1586 헤더와 `/v1/info` 본문 합치기.
#[cfg(test)]
mod relay_meta_tests {
    use super::{merge_meta, RelayMeta};
    use crate::blobio::HealthzHeaders;

    fn s(v: &str) -> Option<String> {
        Some(v.into())
    }

    /// 헤더 값이 먼저, 없는 칸만 본문으로. 404(옛 relay)는 헤더 그대로이고 「못 읽음」이 아니다. 읽기 실패만 「못 읽음」.
    #[test]
    fn 헤더가_먼저고_없는_칸만_본문으로() {
        let body = || {
            Ok(Some(HealthzHeaders {
                protocol: s("8-17"),
                server: None,
                features: s("groups,own_control"),
            }))
        };
        assert_eq!(
            merge_meta(None, None, body()),
            RelayMeta {
                protocol: s("8-17"),
                features: s("groups,own_control"),
                missing: false
            }
        );
        assert_eq!(
            merge_meta(s("8-16"), None, body()),
            RelayMeta {
                protocol: s("8-16"),
                features: s("groups,own_control"),
                missing: false
            },
            "기능 헤더만 지워짐"
        );
        assert_eq!(
            merge_meta(None, None, Ok(None)),
            RelayMeta::default(),
            "404 = 옛 relay — 지금처럼 healthz 길"
        );
        assert_eq!(
            merge_meta(s("8-17"), None, Err(std::io::ErrorKind::TimedOut.into())),
            RelayMeta {
                protocol: s("8-17"),
                features: None,
                missing: true
            }
        );
    }
}

#[cfg(test)]
mod rejoin_wait_tests {
    use super::{rejoin_holds, rejoin_lost, waits_rejoin_result, REJOIN_HOLD};
    use std::time::Duration;

    #[test]
    fn 확정을_기다리는_그룹의_행만_다시_들기_기다림이다() {
        let pending = |g: &str| g == "g1";
        // 그 그룹의 글 — 대상 꼴이 서버가 붙든 안 붙든.
        let no = || false;
        assert!(waits_rejoin_result(Some("+g1"), no, pending));
        assert!(waits_rejoin_result(Some("+g1@local"), no, pending));
        // 다시 들기 행 자체는 나가야 한다.
        assert!(!waits_rejoin_result(Some("+g1"), || true, pending));
        // 다른 그룹·사람 대상·대상 없는 행은 그대로.
        // 다른 그룹·사람 대상·대상 없는 행은 그대로 — 행 평문도 읽지 않는다.
        let unread = || -> bool { panic!("기다리지 않는 행의 평문을 읽음") };
        assert!(!waits_rejoin_result(Some("+g2"), unread, pending));
        assert!(!waits_rejoin_result(Some("bob@local"), unread, pending));
        assert!(!waits_rejoin_result(Some("g1"), unread, pending));
        assert!(!waits_rejoin_result(None, unread, pending));
    }

    /// #1745: 결과를 놓쳤다고 보는 것은 「신호가 또 왔고 확정 창이 지남」 하나뿐이다.
    #[test]
    fn 신호가_또_왔고_창이_지났을_때만_결과를_놓친_다시_들기다() {
        let (inside, past) = (REJOIN_HOLD - Duration::from_secs(1), REJOIN_HOLD);
        assert!(rejoin_lost(past, true), "창 뒤의 신호");
        assert!(!rejoin_lost(inside, true), "창 안의 신호 — 기다린다");
        assert!(!rejoin_lost(past, false), "신호 없이 창만 지남 — 그대로");
        assert!(
            !rejoin_lost(REJOIN_HOLD * 60, false),
            "오래 지나도 신호가 없으면 그대로"
        );
    }

    /// #1745: 신호를 받아 둔 그룹의 글은 창이 지나도 걷기(다시 들기)보다 먼저 나가지 않는다 — 상한은 창의 두 배.
    #[test]
    fn 신호를_받아_둔_그룹의_글은_창이_지나도_걷힐_때까지_쥔다() {
        let inside = REJOIN_HOLD - Duration::from_secs(1);
        assert!(rejoin_holds(inside, false));
        assert!(rejoin_holds(inside, true));
        assert!(
            !rejoin_holds(REJOIN_HOLD, false),
            "신호가 없으면 창까지만(옛 동작)"
        );
        assert!(rejoin_holds(REJOIN_HOLD, true));
        assert!(
            !rejoin_holds(REJOIN_HOLD * 2, true),
            "걷기가 안 돌아도 영영 쥐지 않는다"
        );
    }
    /// #1947: 기능 표시가 없는 relay 로는 중단 사유 undeliverable 을 session_exited 로 바꿔 보낸다 — 그 밖의 프레임은 그대로.
    #[test]
    fn 옛_relay_로는_undeliverable_을_session_exited_로_보낸다() {
        let st = r#"{"type":"sender_status","msg_id":"m","state":"aborted","abort_reason":"undeliverable"}"#;
        let f: serde_json::Value =
            serde_json::from_str(&crate::conn::lower_undeliverable(st)).unwrap();
        assert_eq!(f["abort_reason"], "session_exited");
        assert_eq!(f["state"], "aborted");
        let other = r#"{"type":"sender_status","msg_id":"m","state":"aborted","abort_reason":"turn_ended"}"#;
        assert_eq!(crate::conn::lower_undeliverable(other), other);
    }
}
