"""
Unit Tests for Packet Capture & Simulator Engine.
"""

from app.packet_capture.simulator import simulator


def test_packet_simulator_generation():
    packet = simulator.generate_single_packet("dos")
    assert packet["protocol_type"] in ["tcp", "udp", "icmp"]
    assert packet["flag"] == "S0"
    assert "src_ip" in packet
    assert "dst_ip" in packet


def test_packet_simulator_random():
    packet = simulator.generate_single_packet()
    assert "protocol_type" in packet
    assert "src_bytes" in packet
    assert "count" in packet
