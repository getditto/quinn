//! Counterfactual loss-timer experiment; no production configuration change.

use super::*;

#[derive(Debug)]
struct Outcome {
    lost: u64,
    congestion_events: u64,
    received_pings: u64,
    first_loss: Option<Duration>,
}

fn delayed_or_dropped_ping(time_threshold: f32, drop_original: bool) -> Outcome {
    let mut config = client_config_with_deterministic_pns();
    Arc::get_mut(&mut config.transport)
        .unwrap()
        .packet_threshold(16)
        .time_threshold(time_threshold)
        .mtu_discovery_config(None);
    let mut pair = Pair::default_with_deterministic_pns();
    pair.latency = Duration::from_millis(20);
    let (client, server) = pair.connect_with(config);
    pair.drive();
    assert!(pair.server.inbound.is_empty());
    let before = pair.client_conn_mut(client).stats();
    let received_before = pair.server_conn_mut(server).stats().frame_rx.ping;
    let start = pair.time;

    pair.client_conn_mut(client).ping();
    pair.drive_client();
    assert_eq!(pair.server.inbound.len(), 1);
    let mut original = pair.server.inbound.pop_front().unwrap();
    original.0 += Duration::from_millis(60);
    for _ in 0..3 {
        pair.time += Duration::from_millis(1);
        pair.client_conn_mut(client).ping();
        pair.drive_client();
    }
    assert_eq!(pair.server.inbound.len(), 3);
    if !drop_original {
        pair.server.inbound.push_back(original);
        pair.server.inbound.make_contiguous().sort_by_key(|x| x.0);
    }

    let mut first_loss = None;
    let mut done = false;
    for _ in 0..200 {
        let processing_time = pair.time;
        let active = pair.step();
        if pair.client_conn_mut(client).stats().path.lost_packets > before.path.lost_packets {
            first_loss.get_or_insert(processing_time - start);
        }
        if !active {
            // An original datagram can remain in the simulated network after
            // the sender has removed it from its in-flight accounting.
            if let Some((at, _, _)) = pair.server.inbound.front() {
                pair.time = pair.time.max(*at);
                continue;
            }
            done = true;
            break;
        }
    }
    assert!(done, "simulation did not settle");
    let after = pair.client_conn_mut(client).stats();
    Outcome {
        lost: after.path.lost_packets - before.path.lost_packets,
        congestion_events: after.path.congestion_events - before.path.congestion_events,
        received_pings: pair.server_conn_mut(server).stats().frame_rx.ping - received_before,
        first_loss,
    }
}

#[test]
fn delayed_original_can_trigger_time_loss_with_packet_threshold_sixteen() {
    let _guard = subscribe();
    let default = delayed_or_dropped_ping(9.0 / 8.0, false);
    let relaxed = delayed_or_dropped_ping(3.0, false);
    eprintln!("NETW2833 delayed default={default:?} relaxed={relaxed:?}");
    assert_eq!(default.received_pings, 4);
    assert_eq!(relaxed.received_pings, 4);
    assert!(default.lost > 0 && default.congestion_events > 0);
    assert_eq!(relaxed.lost, 0);
    assert_eq!(relaxed.congestion_events, 0);
}

#[test]
fn a_larger_time_threshold_delays_detection_of_a_real_drop() {
    let _guard = subscribe();
    let default = delayed_or_dropped_ping(9.0 / 8.0, true);
    let relaxed = delayed_or_dropped_ping(3.0, true);
    eprintln!("NETW2833 dropped default={default:?} relaxed={relaxed:?}");
    assert_eq!(default.received_pings, 3);
    assert_eq!(relaxed.received_pings, 3);
    assert!(default.lost > 0 && relaxed.lost > 0);
    assert!(relaxed.first_loss.unwrap() > default.first_loss.unwrap());
}
