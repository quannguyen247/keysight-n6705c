"""Bounded Dolev-Yao symbolic verification for the capability-tiered PQC protocol.

Verifies two finite-state models using exhaustive breadth-first search:
  1. Local AEAD layer: honest devices, a compromised peer holding its own key,
     persistent monotonic counters, and reset re-keying (P1 Origin, P2 Freshness,
     and Nonce Uniqueness), plus three negative ablation checks.
  2. Multi-session, two-peer uplink handshake (3-flight authenticated ephemeral
     ML-KEM/ML-DSA with monotonic session counter and Flight-3 AEAD key
     confirmation): honest peer D1, compromised registered peer D2 holding sk_D2,
     cloud C, two sessions per peer (with both concurrent-D1 and 3-session
     bounds checked), active Dolev-Yao attacker, and post-handshake reveal of
     long-term keys (sk_D1, sk_C, and any static KEM key or retained dk_e).
     Checks secrecy (P3a), forward secrecy on pre-compromise sessions (P3b),
     mutual injective agreement and key confirmation (P3c), bilateral unknown
     key-share (UKS) resistance (P3d), and stale Flight-1 exact-replay
     amplification resistance (P3e), plus seven negative ablation checks that
     produce minimal counterexample traces.

Standard library only; deterministic and directly reproducible.
"""

from __future__ import annotations

import argparse
import json
from collections import deque


# ---------------------------------------------------------------------------
# Model 1: Local AEAD layer (Device <-> Managed Gateway)
# ---------------------------------------------------------------------------

def verify_local_layer(
    num_honest: int = 2,
    max_ctr: int = 2,
    *,
    shared_group_key: bool = False,
    reset_without_rekey: bool = False,
    drop_gw_counter: bool = False,
) -> dict[str, object]:
    """Exhaustive BFS over the local AEAD layer."""
    honest_ids = tuple(f"D{i + 1}" for i in range(num_honest))
    comp_id = "D_bad"
    all_ids = honest_ids + (comp_id,)

    def key_of(dev: str, epoch: int) -> str:
        return f"K_grp_e{epoch}" if shared_group_key else f"K_{dev}_e{epoch}"

    init_epochs = (0,) * num_honest
    init_ctrs = (1,) * num_honest
    init_gw = tuple((0, 0) for _ in all_ids)
    # Track exact frames already accepted at gateway so out-of-order first delivery
    # is distinguished from true duplicate replay when drop_gw_counter=True.
    start = (init_epochs, init_ctrs, init_gw, frozenset(), frozenset())
    visited = {start}
    queue = deque([(start, [])])
    states = 0
    violation = None

    while queue:
        (epochs, ctrs, gw, net, accepted_frames), trace = queue.popleft()
        states += 1

        # Action A: Honest device i sends next AEAD frame
        for i, dev in enumerate(honest_ids):
            if ctrs[i] <= max_ctr:
                ep = epochs[i]
                ct = ctrs[i]
                k = key_of(dev, ep)
                frame = (dev, k, ep, ct, "honest")
                if any(f[1] == k and f[2] == ep and f[3] == ct for f in net):
                    violation = {
                        "property": "NonceUniqueness",
                        "action": f"send({dev}, ep={ep}, ctr={ct}, key={k})",
                        "trace": trace + [f"send({dev}, ep={ep}, ctr={ct})"],
                    }
                    break
                new_ctrs = ctrs[:i] + (ct + 1,) + ctrs[i + 1:]
                nxt = (epochs, new_ctrs, gw, net | {frame}, accepted_frames)
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, trace + [f"send({dev}, ep={ep}, ctr={ct})"]))
        if violation:
            break

        # Action B: Honest device i resets (at most once, after sending >=1 frame)
        for i, dev in enumerate(honest_ids):
            if epochs[i] == 0 and ctrs[i] > 1:
                if reset_without_rekey:
                    new_epochs = epochs
                    new_ctrs = ctrs[:i] + (1,) + ctrs[i + 1:]
                    label = f"reset_no_rekey({dev})"
                else:
                    new_epochs = epochs[:i] + (1,) + epochs[i + 1:]
                    new_ctrs = ctrs[:i] + (1,) + ctrs[i + 1:]
                    label = f"reset_rekey({dev}, ep=1)"
                nxt = (new_epochs, new_ctrs, gw, net, accepted_frames)
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, trace + [label]))

        # Action C: Compromised device D_bad crafts frames across epochs/counters using its own key
        for ep_atk in (0, 1):
            atk_key = key_of(comp_id, ep_atk)
            for claimed_idx, claimed_dev in enumerate(all_ids):
                expected_key = key_of(claimed_dev, ep_atk)
                if atk_key != expected_key:
                    continue
                if claimed_dev in honest_ids:
                    for ct_atk in range(1, max_ctr + 1):
                        if any(f[1] == atk_key and f[2] == ep_atk and f[3] == ct_atk for f in net):
                            violation = {
                                "property": "NonceUniqueness",
                                "action": f"forge({claimed_dev}, key={atk_key}, ep={ep_atk}, ctr={ct_atk})",
                                "trace": trace + [f"forge({claimed_dev}, ep={ep_atk}, ctr={ct_atk})"],
                            }
                            break
                        gw_ep, gw_ct = gw[claimed_idx]
                        if drop_gw_counter or (ep_atk, ct_atk) > (gw_ep, gw_ct):
                            violation = {
                                "property": "P1_Origin",
                                "action": f"gw_accept_forged({claimed_dev}, ep={ep_atk}, ctr={ct_atk})",
                                "trace": trace + [f"forge({claimed_dev}, ep={ep_atk}, ctr={ct_atk})", f"gw_accept({claimed_dev})"],
                            }
                            break
                    if violation:
                        break
            if violation:
                break
        if violation:
            break

        # Action D: Network delivers (or replays/reorders) any frame in net to gateway
        for frame in net:
            dev, k, ep, ct, _ = frame
            idx = all_ids.index(dev)
            gw_ep, gw_ct = gw[idx]
            if k != key_of(dev, ep):
                continue
            is_fresh = (ep, ct) > (gw_ep, gw_ct)
            fid = (dev, ep, ct)
            if drop_gw_counter:
                if fid in accepted_frames:
                    violation = {
                        "property": "P2_Freshness",
                        "action": f"gw_replay_accept({dev}, ep={ep}, ctr={ct})",
                        "trace": trace + [f"replay_deliver({dev}, ep={ep}, ctr={ct})"],
                    }
                    break
                new_gw = gw[:idx] + (max((gw_ep, gw_ct), (ep, ct)),) + gw[idx + 1:]
                nxt = (epochs, ctrs, new_gw, net, accepted_frames | {fid})
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, trace + [f"deliver({dev}, ep={ep}, ctr={ct})"]))
            else:
                if is_fresh:
                    new_gw = gw[:idx] + ((ep, ct),) + gw[idx + 1:]
                    nxt = (epochs, ctrs, new_gw, net, accepted_frames | {fid})
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((nxt, trace + [f"deliver({dev}, ep={ep}, ctr={ct})"]))
        if violation:
            break

    return {
        "model": "local_aead",
        "num_honest": num_honest,
        "max_ctr": max_ctr,
        "ablation": {
            "shared_group_key": shared_group_key,
            "reset_without_rekey": reset_without_rekey,
            "drop_gw_counter": drop_gw_counter,
        },
        "reachable_states": states,
        "safe": violation is None,
        "violation": violation,
    }


# ---------------------------------------------------------------------------
# Model 2: Multi-session, two-peer 3-flight uplink handshake (D1, D2, Cloud C)
# ---------------------------------------------------------------------------

def verify_uplink_multisession(
    max_sessions: int = 2,
    *,
    allow_concurrent_d1: bool = False,
    cap_cloud_sessions: int | None = None,
    cap_c_pending: int | None = None,
    omit_id_binding: bool = False,
    omit_ctr_check: bool = False,
    omit_sig_d: bool = False,
    omit_sig_c: bool = False,
    static_cloud_kem: bool = False,
    retain_dke: bool = False,
    omit_flight3_kc: bool = False,
) -> dict[str, object]:
    """Exhaustive Dolev-Yao BFS over multi-session, two-peer uplink handshake.

    Models:
      - D1 (honest peer), D2 (compromised registered peer with valid sk_D2), C (cloud)
      - Post-handshake Compromise(sk_D1, sk_C): reveals sk_D1 and sk_C to the attacker,
        plus dk_C_static (when static_cloud_kem=True) or retained dk_e (when retain_dke=True).
        After compromise, the attacker can sign M1 as D1 and M2 as C; forward secrecy
        and pre-compromise session secrecy are checked specifically on sessions
        completed BEFORE Compromise.
      - Bilateral UKS check on both D1 and C, plus strict peer/counter binding in Flight 3.
    """
    max_c_ss = (2 * max_sessions) if cap_cloud_sessions is None else cap_cloud_sessions

    def kdf(ss_id: str, peer: str, cnt: int, pk_e: str, c_kem: str) -> str:
        if omit_id_binding:
            return f"K({ss_id},{pk_e},{c_kem})"
        return f"K({ss_id},{peer},C,{cnt},{pk_e},{c_kem})"

    # State tuple (15 elements):
    #   0: d1_next_cnt (int)
    #   1: d1_pending (tuple of (cnt, pk_e))
    #   2: d1_done (tuple of (cnt, pk_e, c_kem, k_sess, ss_id, pre_comp: bool))
    #   3: d1_retained_pks (frozenset of pk_e whose dk_e was NOT erased)
    #   4: c_last_cnt ((last_D1, last_D2))
    #   5: c_proc_hist (tuple of (peer, cnt, pk_e, ss_id, pre_comp: bool))
    #   6: c_pending (tuple of (peer, cnt, pk_e, c_kem, k_sess, ss_id, pre_comp: bool))
    #   7: c_done (tuple of (peer, cnt, pk_e, c_kem, k_sess, ss_id, pre_comp: bool))
    #   8: c_next_ss (int)
    #   9: atk_m1s (frozenset)
    #  10: atk_m2s (frozenset)
    #  11: atk_m3s (frozenset)
    #  12: atk_pks (frozenset)
    #  13: atk_ss_known (frozenset)
    #  14: comp_lt (bool)
    start = (
        1, (), (), frozenset(),
        (0, 0), (), (), (), 1,
        frozenset(), frozenset(), frozenset(), frozenset({"pk_atk"}), frozenset(), False,
    )

    visited = {start}
    queue = deque([(start, [])])
    states = 0
    violation = None

    def check_invariants(st, trace) -> dict[str, object] | None:
        (_, d1_pending, d1_done, _, _, c_proc_hist, _, c_done, _, _, _, _, _, atk_ss_known, comp_lt) = st

        # P3e: Pre-crypto stale Flight-1 exact-replay amplification check (on pre-compromise C runs)
        seen_proc_d1 = set()
        for peer, cnt, _, _, was_pre in c_proc_hist:
            if peer == "D1" and was_pre:
                if cnt in seen_proc_d1:
                    return {
                        "property": "P3e_M1_ReplayDoS",
                        "detail": f"C re-executed PQC verify/encaps/sign on replayed D1 M1(cnt={cnt})",
                        "trace": trace,
                    }
                seen_proc_d1.add(cnt)

        # Check all D1 sessions completed BEFORE long-term key compromise
        for cnt, pk_e, c_kem, k_sess, ss_id, was_pre in d1_done:
            if not was_pre:
                continue
            # P3a / P3b: Secrecy and Forward Secrecy
            if ss_id in atk_ss_known:
                prop = "P3b_ForwardSecrecy" if comp_lt else "P3a_Secrecy"
                return {"property": prop, "detail": f"D1 pre-compromise session cnt={cnt} key {k_sess} exposed", "trace": trace}
            # P3c: Mutual authentication (D1 must not accept attacker-created ciphertext)
            if ss_id.startswith("ss_atk"):
                return {"property": "P3c_MutualAuth", "detail": f"D1 accepted attacker-generated {c_kem}", "trace": trace}
            # P3d (Bilateral UKS — D1 side): Any ss_C_* accepted by D1 must have been generated by C for D1
            if not static_cloud_kem:
                c_for_d1 = any(p == "D1" and c == cnt and pk == pk_e and sid == ss_id for p, c, pk, sid, _ in c_proc_hist)
                if not c_for_d1:
                    return {
                        "property": "P3d_UKS_Resistance",
                        "detail": f"Unilateral UKS on D1: D1 accepted {ss_id} generated by C for another peer",
                        "trace": trace,
                    }

        # Check all C-accepted sessions established BEFORE long-term key compromise
        seen_c_d1_cnts = set()
        for peer, cnt, pk_e, c_kem, k_sess, ss_id, was_pre in c_done:
            if not was_pre:
                continue
            if peer == "D1":
                if cnt in seen_c_d1_cnts:
                    return {"property": "P3e_SessionReplay", "detail": f"C accepted replayed D1 cnt={cnt}", "trace": trace}
                seen_c_d1_cnts.add(cnt)
                d1_init = any(x[0] == cnt and x[1] == pk_e for x in d1_pending) or any(x[0] == cnt and x[1] == pk_e for x in d1_done)
                if not d1_init:
                    return {"property": "P3c_MutualAuth", "detail": f"C accepted D1 session (cnt={cnt}, pk={pk_e}) not initiated by D1", "trace": trace}
                if not any(x[0] == cnt and x[3] == k_sess for x in d1_done):
                    return {"property": "P3c_KeyConfirmation", "detail": f"C accepted D1 session {k_sess} before D1 confirmed", "trace": trace}
            elif peer == "D2":
                # P3d (Cloud-side UKS): C must never bind a D1 session key to D2
                for d1_cnt, _, _, d1_k, _, d1_pre in d1_done:
                    if d1_pre and k_sess == d1_k:
                        return {
                            "property": "P3d_UKS_Resistance",
                            "detail": f"UKS: C bound key {k_sess} to D2 while D1 completed with same key",
                            "trace": trace,
                        }
        return None

    while queue:
        st, trace = queue.popleft()
        states += 1
        inv = check_invariants(st, trace)
        if inv is not None:
            violation = inv
            break

        (d1_next_cnt, d1_pending, d1_done, d1_retained,
         c_last_cnt, c_proc_hist, c_pending, c_done, c_next_ss,
         atk_m1s, atk_m2s, atk_m3s, atk_pks, atk_ss_known, comp_lt) = st

        def push(nxt_st, step_label):
            if nxt_st not in visited:
                visited.add(nxt_st)
                queue.append((nxt_st, trace + [step_label]))

        # 1. D1 initiates a new session (pre-compromise; optionally concurrent)
        can_start_d1 = (not comp_lt) and (d1_next_cnt <= max_sessions) and (allow_concurrent_d1 or len(d1_pending) == 0)
        if can_start_d1:
            cnt = d1_next_cnt
            if static_cloud_kem:
                # Static server KEM: D1 encapsulates directly to static pk_C_static
                pk_e = f"ct_static_D1_{cnt}"
                sig_d = None if omit_sig_d else ("SIG", "D1", None if omit_id_binding else "D1", cnt, pk_e)
                m1 = ("M1", "D1", cnt, pk_e, sig_d)
            else:
                pk_e = f"pk_D1_{cnt}"
                sig_d = None if omit_sig_d else ("SIG", "D1", None if omit_id_binding else "D1", cnt, pk_e)
                m1 = ("M1", "D1", cnt, pk_e, sig_d)
            push((
                d1_next_cnt + 1, d1_pending + ((cnt, pk_e),), d1_done, d1_retained,
                c_last_cnt, c_proc_hist, c_pending, c_done, c_next_ss,
                atk_m1s | {m1}, atk_m2s, atk_m3s, atk_pks | {pk_e}, atk_ss_known, comp_lt,
            ), f"D1_send_M1(cnt={cnt}, pk={pk_e})")

        # 2. Candidate M1 messages available to attacker (observed + D2-signed + forged if omit_sig_d or comp_lt)
        candidate_m1s = list(atk_m1s)
        for pk_cand in sorted(atk_pks):
            for cnt_cand in range(1, max_sessions + 1):
                sig_d2 = None if omit_sig_d else ("SIG", "D2", None if omit_id_binding else "D2", cnt_cand, pk_cand)
                candidate_m1s.append(("M1", "D2", cnt_cand, pk_cand, sig_d2))
                if omit_sig_d:
                    candidate_m1s.append(("M1", "D1", cnt_cand, pk_cand, None))
                elif comp_lt:
                    # Post-compromise: attacker actually possesses sk_D1 and can sign as D1
                    sig_d1_forged = ("SIG", "D1", None if omit_id_binding else "D1", cnt_cand, pk_cand)
                    candidate_m1s.append(("M1", "D1", cnt_cand, pk_cand, sig_d1_forged))

        # 3. Cloud C processes an M1 message
        pending_ok = (cap_c_pending is None) or (len(c_pending) < cap_c_pending)
        if c_next_ss <= max_c_ss and pending_ok:
            for m1 in candidate_m1s:
                _, peer, cnt, pk_e, sig_d = m1
                pidx = 0 if peer == "D1" else 1
                if not omit_ctr_check and cnt <= c_last_cnt[pidx]:
                    continue
                if not omit_sig_d:
                    if sig_d is None or sig_d[1] != peer or sig_d[3] != cnt or sig_d[4] != pk_e:
                        continue
                    if not omit_id_binding and sig_d[2] != peer:
                        continue
                new_last = (cnt, c_last_cnt[1]) if pidx == 0 else (c_last_cnt[0], cnt)
                ss_id = f"ss_static_{pk_e}" if static_cloud_kem else f"ss_C_{c_next_ss}"
                c_kem = pk_e if static_cloud_kem else f"ct({pk_e},{ss_id})"
                k_sess = kdf(ss_id, peer, cnt, pk_e, c_kem)
                sig_c = None if omit_sig_c else ("SIGC", None if omit_id_binding else peer, cnt, pk_e, c_kem)
                m2 = ("M2", peer, cnt, pk_e, c_kem, ss_id, sig_c)
                was_pre = not comp_lt
                new_proc = c_proc_hist + ((peer, cnt, pk_e, ss_id, was_pre),)
                # Attacker learns ss immediately if pk_e is pk_atk, or if comp_lt revealed dk_C_static / retained dk_e
                learned = set()
                if pk_e == "pk_atk":
                    learned.add(ss_id)
                if comp_lt and (static_cloud_kem or pk_e in d1_retained):
                    learned.add(ss_id)
                new_atk_ss = atk_ss_known | learned
                if omit_flight3_kc:
                    new_c_pend = c_pending
                    new_c_done = c_done + ((peer, cnt, pk_e, c_kem, k_sess, ss_id, was_pre),)
                else:
                    new_c_pend = c_pending + ((peer, cnt, pk_e, c_kem, k_sess, ss_id, was_pre),)
                    new_c_done = c_done
                push((
                    d1_next_cnt, d1_pending, d1_done, d1_retained,
                    new_last, new_proc, new_c_pend, new_c_done, c_next_ss + 1,
                    atk_m1s, atk_m2s | {m2}, atk_m3s, atk_pks, new_atk_ss, comp_lt,
                ), f"C_proc_M1({peer}, cnt={cnt}, pk={pk_e})->M2({ss_id})")

        # 4. D1 processes M2 for any pending D1 handshake
        for pidx_d1, (d1_cnt, d1_pk) in enumerate(d1_pending):
            candidate_m2s = list(atk_m2s)
            if omit_sig_c:
                candidate_m2s.append(("M2", "D1", d1_cnt, d1_pk, f"ct({d1_pk},ss_atk)", "ss_atk", None))
            elif comp_lt:
                # Post-compromise: attacker holds sk_C and can forge valid sig_C for ss_atk
                c_forged = f"ct({d1_pk},ss_atk_post)"
                sig_c_forged = ("SIGC", None if omit_id_binding else "D1", d1_cnt, d1_pk, c_forged)
                candidate_m2s.append(("M2", "D1", d1_cnt, d1_pk, c_forged, "ss_atk_post", sig_c_forged))
            for m2 in candidate_m2s:
                _, _, _, m2_pk, c_kem, ss_id, sig_c = m2
                if m2_pk != d1_pk:
                    continue
                if not omit_sig_c:
                    if sig_c is None or sig_c[2] != d1_cnt or sig_c[3] != d1_pk or sig_c[4] != c_kem:
                        continue
                    if not omit_id_binding and sig_c[1] != "D1":
                        continue
                k_sess = kdf(ss_id, "D1", d1_cnt, d1_pk, c_kem)
                new_atk_ss = atk_ss_known | ({ss_id} if ss_id.startswith("ss_atk") else set())
                new_retained = d1_retained | ({d1_pk} if retain_dke else set())
                m3 = ("M3", "D1", d1_cnt, k_sess)
                new_pend_d1 = d1_pending[:pidx_d1] + d1_pending[pidx_d1 + 1:]
                was_pre = not comp_lt
                push((
                    d1_next_cnt, new_pend_d1, d1_done + ((d1_cnt, d1_pk, c_kem, k_sess, ss_id, was_pre),), new_retained,
                    c_last_cnt, c_proc_hist, c_pending, c_done, c_next_ss,
                    atk_m1s, atk_m2s, atk_m3s | {m3}, atk_pks, new_atk_ss, comp_lt,
                ), f"D1_accept_M2(cnt={d1_cnt}, {c_kem})->M3")

        # 5. Cloud C processes Flight-3 key confirmation M3 (strict peer + cnt + k_sess binding)
        if not omit_flight3_kc and c_pending:
            for idx, p_entry in enumerate(c_pending):
                peer, cnt, pk_e, c_kem, k_sess, ss_id, was_pre = p_entry
                if omit_id_binding:
                    # Without peer identity in KDF/tau_D, any observed M3 with matching k_sess & cnt confirms
                    can_confirm = any(m3[3] == k_sess and m3[2] == cnt for m3 in atk_m3s) or (ss_id in atk_ss_known)
                else:
                    can_confirm = (
                        any(m3[1] == peer and m3[2] == cnt and m3[3] == k_sess for m3 in atk_m3s)
                        or (ss_id in atk_ss_known)
                    )
                if can_confirm:
                    new_pend = c_pending[:idx] + c_pending[idx + 1:]
                    new_done = c_done + (p_entry,)
                    push((
                        d1_next_cnt, d1_pending, d1_done, d1_retained,
                        c_last_cnt, c_proc_hist, new_pend, new_done, c_next_ss,
                        atk_m1s, atk_m2s, atk_m3s, atk_pks, atk_ss_known, comp_lt,
                    ), f"C_confirm_M3({peer}, cnt={cnt}, {k_sess})")

        # 6. Post-handshake long-term key compromise (reveals sk_D1, sk_C; plus dk_C_static or retained dk_e)
        if not comp_lt and len(d1_done) >= 1:
            leaked_ss = set()
            if static_cloud_kem:
                # Compromising static dk_C_static decapsulates all recorded static ciphertexts
                for _, _, _, _, ss_id, _ in d1_done:
                    leaked_ss.add(ss_id)
            if retain_dke:
                # Compromising D1 when dk_e was NOT erased exposes recorded ephemeral ciphertexts
                for _, pk_e, _, _, ss_id, _ in d1_done:
                    if pk_e in d1_retained:
                        leaked_ss.add(ss_id)
            push((
                d1_next_cnt, d1_pending, d1_done, d1_retained,
                c_last_cnt, c_proc_hist, c_pending, c_done, c_next_ss,
                atk_m1s, atk_m2s, atk_m3s, atk_pks, atk_ss_known | leaked_ss, True,
            ), "Compromise(sk_D1, sk_C)")

    return {
        "model": "uplink_3flight_multisession",
        "max_sessions": max_sessions,
        "allow_concurrent_d1": allow_concurrent_d1,
        "cap_cloud_sessions": max_c_ss,
        "cap_c_pending": cap_c_pending,
        "ablation": {
            "omit_id_binding": omit_id_binding,
            "omit_ctr_check": omit_ctr_check,
            "omit_sig_d": omit_sig_d,
            "omit_sig_c": omit_sig_c,
            "static_cloud_kem": static_cloud_kem,
            "retain_dke": retain_dke,
            "omit_flight3_kc": omit_flight3_kc,
        },
        "reachable_states": states,
        "safe": violation is None,
        "violation": violation,
    }


def run_all() -> dict[str, object]:
    return {
        "local_baseline_2dev_ctr2": verify_local_layer(num_honest=2, max_ctr=2),
        "local_ablation_shared_key": verify_local_layer(num_honest=2, max_ctr=2, shared_group_key=True),
        "local_ablation_reset_no_rekey": verify_local_layer(num_honest=2, max_ctr=2, reset_without_rekey=True),
        "local_ablation_drop_gw_ctr": verify_local_layer(num_honest=2, max_ctr=2, drop_gw_counter=True),
        # Uncapped c_pending, full 2 sessions/peer (4 cloud sessions total), concurrent D1 enabled!
        "uplink_baseline_2peer_2sess_conc": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True),
        # 3 sessions/peer with serial D1 and bounded 4 cloud sessions + 2 pending for fast scaling check
        "uplink_baseline_2peer_3sess_seq": verify_uplink_multisession(max_sessions=3, allow_concurrent_d1=False, cap_cloud_sessions=4, cap_c_pending=2),
        "uplink_ablation_omit_id_binding": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, omit_id_binding=True),
        "uplink_ablation_omit_ctr_check": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, omit_ctr_check=True),
        "uplink_ablation_omit_sig_d": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, omit_sig_d=True),
        "uplink_ablation_omit_sig_c": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, omit_sig_c=True),
        "uplink_ablation_static_kem": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, static_cloud_kem=True),
        "uplink_ablation_retain_dke": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, retain_dke=True),
        "uplink_ablation_omit_flight3_kc": verify_uplink_multisession(max_sessions=2, allow_concurrent_d1=True, omit_flight3_kc=True),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print full JSON report")
    args = parser.parse_args()
    res = run_all()
    if args.json:
        print(json.dumps(res, indent=2))
        return
    all_ok = True
    for name, item in res.items():
        expect_safe = "baseline" in name
        ok = (item["safe"] == expect_safe)
        all_ok = all_ok and ok
        status = "PASS" if ok else "FAIL"
        v = item["violation"]
        vstr = "SAFE" if v is None else f"BROKEN({v['property']}, len={len(v['trace'])})"
        print(f"[{status}] {name:34s}: states={item['reachable_states']:6d} | {vstr}")
    if not all_ok:
        raise SystemExit(1)
    print("ALL BASELINE PROPERTIES VERIFIED AND ALL 10 ABLATION COUNTEREXAMPLES CONFIRMED.")


if __name__ == "__main__":
    main()
