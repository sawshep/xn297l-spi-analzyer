from saleae.analyzers import HighLevelAnalyzer, AnalyzerFrame, StringSetting, NumberSetting, ChoicesSetting

class Hla(HighLevelAnalyzer):
    """
    XN297LBW 2.4GHz Transceiver SPI Protocol Decoder

    Decodes SPI commands according to Section 7 (SPI Control Interface)
    and Section 8 (Register Map) of the XN297L datasheet, plus
    XN297L-specific extended commands.

    """

    # State machine for following bytes
    FOLLOWING_NONE = 0
    FOLLOWING_READ_REG = 1       # Reading register bytes from MISO
    FOLLOWING_WRITE_REG = 2      # Writing register bytes on MOSI
    FOLLOWING_READ_PAYLOAD = 3   # Reading RX payload from MISO
    FOLLOWING_WRITE_PAYLOAD = 4  # Writing TX payload on MOSI
    FOLLOWING_ACTIVATE = 5       # Waiting for ACTIVATE/DEACTIVATE data byte
    FOLLOWING_CE_FSPI = 6        # Waiting for CE_FSPI data byte
    FOLLOWING_RST_FSPI = 7       # Waiting for RST_FSPI data byte
    FOLLOWING_STATUS = 8         # Expecting status byte response
    FOLLOWING_CAL = 9            # Calibration data bytes
    FOLLOWING_SCRAMBLE = 10      # Scramble/address bytes

    following_type = 0
    current_register = None
    current_command = None
    byte_index = 0
    cal_name = ""

    # XN297L Register Map (from Section 8 of datasheet)
    register_map = {
        0x00: "CONFIG",
        0x01: "EN_AA",
        0x02: "EN_RXADDR",
        0x03: "SETUP_AW",
        0x04: "SETUP_RETR",
        0x05: "RF_CH",
        0x06: "RF_SETUP",
        0x07: "STATUS",
        0x08: "OBSERVE_TX",
        0x09: "DATAOUT",
        0x0A: "RX_ADDR_P0",
        0x0B: "RX_ADDR_P1",
        0x0C: "RX_ADDR_P2",
        0x0D: "RX_ADDR_P3",
        0x0E: "RX_ADDR_P4",
        0x0F: "RX_ADDR_P5",
        0x10: "TX_ADDR",
        0x11: "RX_PW_P0",
        0x12: "RX_PW_P1",
        0x13: "RX_PW_P2",
        0x14: "RX_PW_P3",
        0x15: "RX_PW_P4",
        0x16: "RX_PW_P5",
        0x17: "FIFO_STATUS",
        0x19: "DEMOD_CAL",
        0x1A: "RF_CAL2",
        0x1B: "DEM_CAL2",
        0x1C: "DYNPD",
        0x1D: "FEATURE",
        0x1E: "RF_CAL",
        0x1F: "BB_CAL",
    }

    # XN297L calibration commands: command -> (name, num_bytes)
    calibration_commands = {
        0xBC: ("CAL_BC", 3),
        0xCC: ("CAL_CC", 3),
        0xFC: ("CAL_FC", 1),
        0xC4: ("CAL_C4", 2),
        0x84: ("CAL_84", 1),
        0xA4: ("CAL_A4", 1),
        0x44: ("CAL_44", 1),
        0x64: ("CAL_64", 1),
    }

    # XN297L single-byte mode commands
    mode_commands = {
        0x6B: "MODE_6B",
        0x87: "MODE_87",
        0x47: "MODE_47",
        0xD5: "CE_ON_SPI", # Enter RX/TX mode (CE=1 via SPI)
        0xD6: "CE_OFF_SPI", # Standby / channel hop trigger
    }

    # RF_SETUP data rate values
    data_rates = {
        0b00: "1Mbps",
        0b01: "2Mbps",
        0b11: "250kbps",
    }

    # RF_SETUP power levels
    power_levels = {
        0b100111: "11dBm",
        0b010101: "9dBm",
        0b101100: "5dBm",
        0b010100: "4dBm",
        0b101010: "-1dBm",
        0b011001: "-10dBm",
        0b110000: "-23dBm",
    }

    result_types = {
        'read_register': {
            'format': 'Read {{data.register}}'
        },
        'write_register': {
            'format': 'Write {{data.register}}'
        },
        'reg_data': {
            'format': '{{data.register}}[{{data.index}}]: 0x{{data.value_hex}} {{data.decoded}}'
        },
        'read_rx_payload': {
            'format': 'R_RX_PAYLOAD'
        },
        'write_tx_payload': {
            'format': 'W_TX_PAYLOAD'
        },
        'write_tx_payload_noack': {
            'format': 'W_TX_PAYLOAD_NOACK'
        },
        'write_ack_payload': {
            'format': 'W_ACK_PAYLOAD P{{data.pipe}}'
        },
        'payload_byte': {
            'format': 'Data[{{data.index}}]: 0x{{data.value_hex}}'
        },
        'flush_tx': {
            'format': 'FLUSH_TX'
        },
        'flush_rx': {
            'format': 'FLUSH_RX'
        },
        'reuse_tx_pl': {
            'format': 'REUSE_TX_PL'
        },
        'read_rx_pl_wid': {
            'format': 'R_RX_PL_WID'
        },
        'rx_pl_wid_value': {
            'format': 'Width: {{data.width}} bytes'
        },
        'activate': {
            'format': 'ACTIVATE'
        },
        'deactivate': {
            'format': 'DEACTIVATE'
        },
        'ce_on': {
            'format': 'CE_FSPI_ON'
        },
        'ce_off': {
            'format': 'CE_FSPI_OFF'
        },
        'reset_hold': {
            'format': 'RST_HOLD'
        },
        'reset_release': {
            'format': 'RST_RELEASE'
        },
        'nop': {
            'format': 'NOP'
        },
        'status': {
            'format': 'STATUS: 0x{{data.value_hex}} {{data.decoded}}'
        },
        'write_status': {
            'format': 'W_STATUS'
        },
        'write_scramble_addr': {
            'format': 'W_SCRAMBLE_ADDR'
        },
        'scramble_byte': {
            'format': 'Scramble[{{data.index}}]: 0x{{data.value_hex}}'
        },
        'calibration_cmd': {
            'format': '{{data.name}}'
        },
        'calibration_data': {
            'format': '{{data.name}}[{{data.index}}]: 0x{{data.value_hex}}'
        },
        'mode_cmd': {
            'format': '{{data.name}}'
        },
        'unknown': {
            'format': '?: 0x{{data.value_hex}}'
        },
    }

    def __init__(self):
        """Initialize HLA."""
        self._reset_state()

    def _reset_state(self):
        """Reset all state variables."""
        self.following_type = self.FOLLOWING_NONE
        self.current_register = None
        self.current_command = None
        self.byte_index = 0
        self.cal_name = ""

    def get_register_name(self, addr):
        """Get register name from address."""
        if addr is not None and addr in self.register_map:
            return self.register_map[addr]
        return f"REG_0x{addr:02X}" if addr is not None else "?"

    def decode_status(self, value):
        """Decode STATUS register value."""
        parts = []
        if value & 0x40:
            parts.append("RX_DR")
        if value & 0x20:
            parts.append("TX_DS")
        if value & 0x10:
            parts.append("MAX_RT")
        rx_p_no = (value >> 1) & 0x07
        if rx_p_no == 0x07:
            parts.append("RX_EMPTY")
        elif rx_p_no <= 5:
            parts.append(f"P{rx_p_no}")
        if value & 0x01:
            parts.append("TX_FULL")
        return " ".join(parts) if parts else "OK"

    def decode_register_value(self, reg_addr, value):
        """Decode a register value based on the register address."""
        if reg_addr == 0x00: # CONFIG
            parts = []
            if value & 0x80: parts.append("EN_PM")
            if value & 0x08: parts.append("CRC")
            if value & 0x04: parts.append("16b")
            if value & 0x02: parts.append("UP")
            else: parts.append("DN")
            if value & 0x01: parts.append("RX")
            else: parts.append("TX")
            return " ".join(parts)
        elif reg_addr == 0x05: # RF_CH
            return f"{2400 + (value & 0x7F)}MHz"
        elif reg_addr == 0x06: # RF_SETUP
            dr = (value >> 6) & 0x03
            rate = self.data_rates.get(dr, "?")
            pwr = value & 0x3F
            power = self.power_levels.get(pwr, f"0x{pwr:02X}")
            return f"{rate} {power}"
        elif reg_addr == 0x07: # STATUS
            return self.decode_status(value)
        elif reg_addr == 0x17: # FIFO_STATUS
            parts = []
            if value & 0x40: parts.append("TX_REUSE")
            if value & 0x20: parts.append("TX_FULL")
            if value & 0x10: parts.append("TX_EMPTY")
            if value & 0x02: parts.append("RX_FULL")
            if value & 0x01: parts.append("RX_EMPTY")
            return " ".join(parts) if parts else ""
        elif reg_addr == 0x1D: # FEATURE
            parts = []
            if value & 0x04: parts.append("DPL")
            if value & 0x02: parts.append("ACK_PAY")
            if value & 0x01: parts.append("NOACK")
            return " ".join(parts) if parts else ""
        return ""

    def decode(self, frame: AnalyzerFrame):
        """Process a frame from the SPI analyzer."""

        # Reset state on CS assertion (transaction start)
        if frame.type == "enable":
            self._reset_state()
            return None

        # End of transaction
        if frame.type == "disable":
            self._reset_state()
            return None

        if frame.type != "result":
            return None

        mosi_bytes = frame.data.get("mosi", b'\x00')
        miso_bytes = frame.data.get("miso", b'\x00')
        mosi = int.from_bytes(mosi_bytes, "big")
        miso = int.from_bytes(miso_bytes, "big")

        # Handle following bytes based on state

        if self.following_type == self.FOLLOWING_READ_REG:
            decoded = self.decode_register_value(self.current_register, miso) if self.byte_index == 0 else ""
            result = AnalyzerFrame('reg_data', frame.start_time, frame.end_time, {
                'register': self.get_register_name(self.current_register),
                'index': self.byte_index,
                'value_hex': format(miso, '02X'),
                'decoded': decoded
            })
            self.byte_index += 1
            return result

        if self.following_type == self.FOLLOWING_WRITE_REG:
            decoded = self.decode_register_value(self.current_register, mosi) if self.byte_index == 0 else ""
            result = AnalyzerFrame('reg_data', frame.start_time, frame.end_time, {
                'register': self.get_register_name(self.current_register),
                'index': self.byte_index,
                'value_hex': format(mosi, '02X'),
                'decoded': decoded
            })
            self.byte_index += 1
            return result

        if self.following_type == self.FOLLOWING_READ_PAYLOAD:
            result = AnalyzerFrame('payload_byte', frame.start_time, frame.end_time, {
                'index': self.byte_index,
                'value_hex': format(miso, '02X')
            })
            self.byte_index += 1
            return result

        if self.following_type == self.FOLLOWING_WRITE_PAYLOAD:
            result = AnalyzerFrame('payload_byte', frame.start_time, frame.end_time, {
                'index': self.byte_index,
                'value_hex': format(mosi, '02X')
            })
            self.byte_index += 1
            return result

        if self.following_type == self.FOLLOWING_ACTIVATE:
            self.following_type = self.FOLLOWING_STATUS
            if mosi == 0x73:
                return AnalyzerFrame('activate', frame.start_time, frame.end_time, {})
            elif mosi == 0x8C:
                return AnalyzerFrame('deactivate', frame.start_time, frame.end_time, {})
            return None

        if self.following_type == self.FOLLOWING_CE_FSPI:
            self.following_type = self.FOLLOWING_STATUS
            return None

        if self.following_type == self.FOLLOWING_RST_FSPI:
            self.following_type = self.FOLLOWING_STATUS
            if mosi == 0x5A:
                return AnalyzerFrame('reset_hold', frame.start_time, frame.end_time, {})
            elif mosi == 0xA5:
                return AnalyzerFrame('reset_release', frame.start_time, frame.end_time, {})
            return None

        if self.following_type == self.FOLLOWING_STATUS:
            return AnalyzerFrame('status', frame.start_time, frame.end_time, {
                'value_hex': format(miso, '02X'),
                'decoded': self.decode_status(miso)
            })

        if self.following_type == self.FOLLOWING_CAL:
            result = AnalyzerFrame('calibration_data', frame.start_time, frame.end_time, {
                'name': self.cal_name,
                'index': self.byte_index,
                'value_hex': format(mosi, '02X')
            })
            self.byte_index += 1
            return result

        if self.following_type == self.FOLLOWING_SCRAMBLE:
            result = AnalyzerFrame('scramble_byte', frame.start_time, frame.end_time, {
                'index': self.byte_index,
                'value_hex': format(mosi, '02X')
            })
            self.byte_index += 1
            return result

        # Command byte decoding (first byte)
        # Check specific commands BEFORE generic patterns

        # 0xAB = ACTIVATE (XN297L-specific, check before W_ACK_PAYLOAD)
        if mosi == 0xAB:
            self.following_type = self.FOLLOWING_ACTIVATE
            return None

        # R_RX_PL_WID: 0x60
        if mosi == 0x60:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('read_rx_pl_wid', frame.start_time, frame.end_time, {})

        # R_RX_PAYLOAD: 0x61 or 0xE0 (XN297L alternate)
        if mosi == 0x61 or mosi == 0xE0:
            self.following_type = self.FOLLOWING_READ_PAYLOAD
            self.byte_index = 0
            return AnalyzerFrame('read_rx_payload', frame.start_time, frame.end_time, {})

        # Mode commands (single byte, status follows)
        if mosi in self.mode_commands:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('mode_cmd', frame.start_time, frame.end_time, {
                'name': self.mode_commands[mosi]
            })

        # 0x70 = Write STATUS (clear IRQ)
        if mosi == 0x70:
            self.following_type = self.FOLLOWING_WRITE_REG
            self.current_register = 0x07
            self.byte_index = 0
            return AnalyzerFrame('write_status', frame.start_time, frame.end_time, {})

        # Calibration commands
        if mosi in self.calibration_commands:
            name, _ = self.calibration_commands[mosi]
            self.cal_name = name
            self.following_type = self.FOLLOWING_CAL
            self.byte_index = 0
            return AnalyzerFrame('calibration_cmd', frame.start_time, frame.end_time, {
                'name': name
            })

        # 0x54 = Write scramble/address (5 bytes)
        if mosi == 0x54:
            self.following_type = self.FOLLOWING_SCRAMBLE
            self.byte_index = 0
            return AnalyzerFrame('write_scramble_addr', frame.start_time, frame.end_time, {})

        # W_TX_PAYLOAD: 0xA0
        if mosi == 0xA0:
            self.following_type = self.FOLLOWING_WRITE_PAYLOAD
            self.byte_index = 0
            return AnalyzerFrame('write_tx_payload', frame.start_time, frame.end_time, {})

        # FLUSH_TX: 0xE1 or 0xE4 (XN297L uses 0xE4)
        if mosi == 0xE1 or mosi == 0xE4:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('flush_tx', frame.start_time, frame.end_time, {})

        # FLUSH_RX: 0xE2
        if mosi == 0xE2:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('flush_rx', frame.start_time, frame.end_time, {})

        # REUSE_TX_PL: 0xE3
        if mosi == 0xE3:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('reuse_tx_pl', frame.start_time, frame.end_time, {})

        # ACTIVATE: 0x50 (standard) - followed by 0x73 or 0x8C
        if mosi == 0x50:
            self.following_type = self.FOLLOWING_ACTIVATE
            return None

        # W_ACK_PAYLOAD: 0xA8-0xAF (but NOT 0xAB which is ACTIVATE)
        if (mosi & 0xF8) == 0xA8 and mosi != 0xAB:
            pipe = mosi & 0x07
            self.following_type = self.FOLLOWING_WRITE_PAYLOAD
            self.byte_index = 0
            return AnalyzerFrame('write_ack_payload', frame.start_time, frame.end_time, {
                'pipe': str(pipe)
            })

        # W_TX_PAYLOAD_NOACK: 0xB0
        if mosi == 0xB0:
            self.following_type = self.FOLLOWING_WRITE_PAYLOAD
            self.byte_index = 0
            return AnalyzerFrame('write_tx_payload_noack', frame.start_time, frame.end_time, {})

        # CE_FSPI_ON: 0xFD
        if mosi == 0xFD:
            self.following_type = self.FOLLOWING_CE_FSPI
            return AnalyzerFrame('ce_on', frame.start_time, frame.end_time, {})

        # CE_FSPI_OFF: 0xFC
        if mosi == 0xFC:
            self.following_type = self.FOLLOWING_CE_FSPI
            return AnalyzerFrame('ce_off', frame.start_time, frame.end_time, {})

        # RST_FSPI: 0x53
        if mosi == 0x53:
            self.following_type = self.FOLLOWING_RST_FSPI
            return None

        # NOP: 0xFF
        if mosi == 0xFF:
            self.following_type = self.FOLLOWING_STATUS
            return AnalyzerFrame('nop', frame.start_time, frame.end_time, {})

        # R_REGISTER: 000A AAAA (0x00 - 0x1F)
        if (mosi & 0xE0) == 0x00:
            register_addr = mosi & 0x1F
            self.current_register = register_addr
            self.following_type = self.FOLLOWING_READ_REG
            self.byte_index = 0
            return AnalyzerFrame('read_register', frame.start_time, frame.end_time, {
                'register': self.get_register_name(register_addr)
            })

        # W_REGISTER: 001A AAAA (0x20 - 0x3F)
        if (mosi & 0xE0) == 0x20:
            register_addr = mosi & 0x1F
            self.current_register = register_addr
            self.following_type = self.FOLLOWING_WRITE_REG
            self.byte_index = 0
            return AnalyzerFrame('write_register', frame.start_time, frame.end_time, {
                'register': self.get_register_name(register_addr)
            })

        # Unknown command, assume status follows
        self.following_type = self.FOLLOWING_STATUS
        return AnalyzerFrame('unknown', frame.start_time, frame.end_time, {
            'value_hex': format(mosi, '02X')
        })
