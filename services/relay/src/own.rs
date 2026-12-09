//! 내 기기끼리(#870 휴대폰 '내 에이전트'). 저장되는 드문 글(kind `own_*`)은 [`crate::rules::route`]·[`crate::mls`] 가 보고,
//! 여기는 저장하지 않는 두 프레임이다.
//! - `own_stream`: 내 기기 하나에 흘림. 같은 사용자의 폐기 안 된 기기가 지금 hello.own 으로 붙어 있으면 그 연결에만
//!   넘기고, 아니면 버린다. 저장·ack·푸시·오류가 없다. 속(`data`)은 relay 가 모르는 암호문이다.
//! - `own_alert`: 내 맥에 사람 손을 기다리는 카드가 생김(`kind` usage 면 사용량 한도 가까움, #890). 붙지 않은 내 다른 기기에
//!   종류별 고정 문구 푸시(기기마다 종류별 1분에 1번).
//!
//! 어긋나면 모두 조용히 버린다 — 오류를 내면 그 기기가 있는지·붙어 있는지 드러난다.

use std::collections::HashMap;
use std::sync::Mutex;

use lodelai_protocol::constants as c;

use crate::frames::ServerFrame;
use crate::rules::Authed;

/// 보낸 기기 → 받는 기기 짝마다 초당 프레임 수 상한(바이트 상한과 따로 — 작은 프레임을 쏟는 것을 막는다). 화면 4fps 에 상태·청함이
/// 섞여도 넉넉한 값. 선 상수(`OWN_STREAM_FRAMES_PER_S`) — relay-client 가 같은 값 안으로 줄 세워 보낸다(#1042).
pub const STREAM_FRAMES_PER_S: u64 = c::OWN_STREAM_FRAMES_PER_S;

/// own_alert 푸시 간격(기기마다).
pub const ALERT_GAP_MS: i64 = 60_000;

/// 표가 이만큼 넘으면 지난 창의 칸을 지운다.
const PRUNE_AT: usize = 4_096;

/// 짝마다 1초 창의 (창 시작 ms, 바이트, 프레임 수).
type Window = (i64, u64, u64);

/// (보낸 기기, 받는 기기) → 창.
#[derive(Default)]
pub struct StreamGate(Mutex<HashMap<(String, String), Window>>);

impl StreamGate {
    /// 이 프레임을 넘겨도 되나 — 되면 센다.
    pub fn allow(&self, from: &str, to: &str, bytes: u64, now_ms: i64) -> bool {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() >= PRUNE_AT {
            m.retain(|_, (start, _, _)| now_ms - *start < 1_000);
        }
        let e = m
            .entry((from.to_owned(), to.to_owned()))
            .or_insert((now_ms, 0, 0));
        if now_ms - e.0 >= 1_000 {
            *e = (now_ms, 0, 0);
        }
        if e.1 + bytes > c::OWN_STREAM_BYTES_PER_S || e.2 >= STREAM_FRAMES_PER_S {
            return false;
        }
        e.1 += bytes;
        e.2 += 1;
        true
    }
}

/// 기기마다 마지막 kind 푸시 시각(own_alert·초대 따로 하나씩).
#[derive(Default)]
pub struct AlertGate(Mutex<HashMap<String, i64>>);

impl AlertGate {
    pub(crate) fn take(&self, device: &str, now_ms: i64) -> bool {
        self.take_gap(device, now_ms, ALERT_GAP_MS)
    }

    /// `gap_ms` 간격으로 한 번. 표가 차면 지난 칸을 지우고, 그래도 차 있으면 비운다(인증 안 된 값이 열쇠일 때 상한).
    pub(crate) fn take_gap(&self, device: &str, now_ms: i64, gap_ms: i64) -> bool {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() >= PRUNE_AT {
            m.retain(|_, t| now_ms - *t < gap_ms);
            if m.len() >= PRUNE_AT {
                m.clear();
            }
        }
        match m.get(device) {
            Some(t) if now_ms - *t < gap_ms => false,
            _ => {
                m.insert(device.to_owned(), now_ms);
                true
            }
        }
    }

    /// 이 기기의 상한을 푼다(#2450 A6 — 기기가 붙으면 앞 알림을 봤거나 목록에서 본다).
    pub(crate) fn forget(&self, device: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(device);
    }
}

/// base64url(무패딩) 글자 수 → 디코드 바이트 수.
fn decoded_len(b64: &str) -> u64 {
    (b64.len() as u64 * 3) / 4
}

/// C→S `own_stream`. 넘겼으면 `true`(시험용 — 프레임 답은 없다).
pub fn stream(
    app: &crate::Relay,
    who: &Authed,
    to_device: &str,
    epoch: u64,
    seq: u64,
    data: &str,
) -> bool {
    if !who.own || to_device == who.device_id {
        return false;
    }
    let bytes = decoded_len(data);
    if bytes == 0 || bytes > c::OWN_STREAM_MAX_BYTES {
        return false;
    }
    // 같은 사용자의 폐기 안 된 기기만(남의 기기·폐기된 기기는 모르는 기기와 같게 버림).
    match app.db.device(to_device) {
        Ok(Some((owner, _))) if owner == who.user => {}
        _ => return false,
    }
    if !app
        .own_stream_gate
        .allow(&who.device_id, to_device, bytes, app.effects.clock.now().0)
    {
        return false;
    }
    let Ok(frame) =
        serde_json::from_value::<lodelai_protocol::ws::OwnStreamNotice>(serde_json::json!({
            "t": "own_stream",
            "from_device": who.device_id,
            "epoch": epoch,
            "seq": seq,
            "data": data,
        }))
    else {
        return false;
    };
    let frame = ServerFrame::Ws(Box::new(lodelai_protocol::ws::Frame::OwnStreamNotice(
        frame,
    )));
    app.conns.send_device_own(&who.user, to_device, &frame) > 0
}

/// C→S `own_alert`(카드·#890 사용량 한도 가까움·#1249 에이전트 문제·#2137 내 글 안 들어감·#2338 맥 작업 화면 기다림·
/// #2450 ⑤ 꺼져 있던 맥이 켜짐). 푸시를 맡긴 기기(시험용).
pub fn alert(app: &crate::Relay, who: &Authed, kind: crate::frames::AlertKind) -> Vec<String> {
    use crate::frames::AlertKind;
    if !who.own || app.push.get().is_none() {
        return Vec::new();
    }
    // 승인 전 기기는 보내지도 받지도 못한다(#882 리뷰) — 이메일 코드만으로 붙은 기기가 알림을 꾸미거나 받지 않게.
    let eligible = crate::mls::eligible_devices(app, &who.user);
    if !eligible.contains(&who.device_id) {
        return Vec::new();
    }
    let now = app.effects.clock.now().0;
    let targets: Vec<String> = app
        .db
        .devices_of(&who.user)
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.device_id)
        .filter(|d| *d != who.device_id && !app.conns.device_online(d))
        .filter(|d| eligible.contains(d))
        // 옛 앱(hello.own 을 실은 적 없음)은 이 kind 의 문구가 없다 — iOS 는 키 글자를 그대로 띄운다. trouble(#1249)은
        // hello.own_trouble 을 싣고 마지막으로 붙은 기기만(카드 문구로 대신 보내지 않는다 — 틀린 글).
        .filter(|d| match kind {
            AlertKind::Trouble => app.db.device_own_trouble(d).unwrap_or(false),
            // #2137: hello.own_undelivered 를 싣고 마지막으로 붙은 기기만. 보낸 휴대폰이 붙어 있으면 위 거름에서 빠진다(그 기기는
            // own_state 의 gave_up 으로 이미 알린다 — 두 번 울리지 않게).
            AlertKind::Undelivered => app.db.device_own_undelivered(d).unwrap_or(false),
            // #2338: hello.own_waiting 을 싣고 마지막으로 붙은 기기 가운데, 지금 그 기다림을 보이는 현황이 떠 있지 않은 기기만
            // (현황이 끝났거나 지웠거나 떠 있는지 모르면 보낸다 — [`crate::live::shows_waits`]).
            AlertKind::Waiting => {
                app.db.device_own_waiting(d).unwrap_or(false)
                    && !crate::live::shows_waits(app, &who.user, d)
            }
            // #2450 ⑤: hello.own_mac_back 을 싣고 마지막으로 붙은 기기만(두 종류가 한 칸 — 두 문구가 같은 앱 판에 들어감).
            AlertKind::MacBackSent | AlertKind::MacBackLaunch => {
                app.db.device_own_mac_back(d).unwrap_or(false)
            }
            AlertKind::Card | AlertKind::Usage => app
                .db
                .devices_own(std::slice::from_ref(d))
                .is_ok_and(|s| !s.is_empty()),
        })
        .filter(|d| app.db.push_token(d).ok().flatten().is_some())
        // 종류마다 따로 1분 — 카드 알림이 사용량 알림을 (또는 그 반대로) 막지 않는다. 맥 작업 화면 기다림의 10분 묶음은 맥이 한다
        // (#2338 — 묶음 안에 선 새 기다림을 버리지 않고 간격 끝에 아직 서 있으면 부른다. relay 는 버리기만 할 수 있어 여기서 묶지 않음).
        .filter(|d| {
            let key = match kind {
                AlertKind::Card => d.clone(),
                AlertKind::Usage => format!("{d}#usage"),
                AlertKind::Trouble => format!("{d}#trouble"),
                AlertKind::Undelivered => format!("{d}#undelivered"),
                AlertKind::Waiting => format!("{d}#waiting"),
                AlertKind::MacBackSent => format!("{d}#mac_back_sent"),
                AlertKind::MacBackLaunch => format!("{d}#mac_back_launch"),
            };
            app.own_alert_gate.take(&key, now)
        })
        .collect();
    let kind = match kind {
        AlertKind::Card => crate::push::PushKind::OwnAlert,
        AlertKind::Usage => crate::push::PushKind::OwnUsage,
        AlertKind::Trouble => crate::push::PushKind::OwnTrouble,
        AlertKind::Undelivered => crate::push::PushKind::OwnUndelivered,
        AlertKind::Waiting => crate::push::PushKind::OwnWaiting,
        AlertKind::MacBackSent => crate::push::PushKind::OwnMacBackSent,
        AlertKind::MacBackLaunch => crate::push::PushKind::OwnMacBackLaunch,
    };
    crate::push::on_kind(app, &targets, kind);
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_gate_gap_and_full_table_clears() {
        let g = AlertGate::default();
        let ten_min = 600_000;
        assert!(g.take_gap("d1", 0, ten_min));
        assert!(
            !g.take_gap("d1", ten_min - 1, ten_min),
            "창 안 두 번째는 안 남김"
        );
        assert!(g.take_gap("d2", 1, ten_min), "다른 기기는 따로");
        assert!(g.take_gap("d1", ten_min, ten_min), "창 지나면 다시");
        // 창 안 열쇠로 표가 차면 비운다 — 인증 안 된 값이 표를 키우지 못하게.
        for i in 0..PRUNE_AT {
            g.take_gap(&format!("x{i}"), ten_min, ten_min);
        }
        assert!(
            g.take_gap("x0", ten_min + 1, ten_min),
            "찬 표를 비운 뒤라 다시 남김"
        );
        assert!(g.0.lock().unwrap().len() < 8, "비운 뒤 몇 칸만");
    }

    #[test]
    fn stream_gate_caps_bytes_and_frames_per_pair() {
        let g = StreamGate::default();
        let max = c::OWN_STREAM_BYTES_PER_S;
        assert!(g.allow("a", "b", max - 10, 0));
        assert!(!g.allow("a", "b", 11, 500), "1초 안 바이트 넘침");
        assert!(g.allow("a", "c", 11, 500), "다른 짝은 따로");
        assert!(g.allow("a", "b", 11, 1_000), "다음 창");
        for i in 1..STREAM_FRAMES_PER_S {
            assert!(g.allow("x", "y", 1, 2_000 + i64::try_from(i).unwrap_or(0)));
        }
        assert!(g.allow("x", "y", 1, 2_000));
        assert!(!g.allow("x", "y", 1, 2_100), "프레임 수 넘침");
    }

    #[test]
    fn alert_gate_once_per_minute_per_device() {
        let g = AlertGate::default();
        assert!(g.take("d1", 0));
        assert!(!g.take("d1", ALERT_GAP_MS - 1));
        assert!(g.take("d2", 1));
        assert!(g.take("d1", ALERT_GAP_MS));
    }

    #[test]
    fn decoded_len_matches_base64url_unpadded() {
        assert_eq!(decoded_len("AAAA"), 3);
        assert_eq!(decoded_len("AAA"), 2);
        assert_eq!(decoded_len("AA"), 1);
    }
}
