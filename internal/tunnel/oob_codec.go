package tunnel

import (
	"encoding/binary"
	"math"
)

const (
	lossReportOOBLen        = 18
	lossReportMagic0        = 'R'
	lossReportMagic1        = 'L'
	lossReportVersion       = 2
	pathRTTOOBLen           = 6
	pathRTTOOBMagic0        = 'R'
	pathRTTOOBMagic1        = 'T'
	pathRTTOOBVersion       = 1
	lossReportFlagBurstMask = byte(0x03)
	owdQueueInvalid         = uint16(0xFFFF)
)

// encodeLossReportOOB encodes an 18-byte receiver->sender physical loss + OWD report.
func encodeLossReportOOB(lossPermille uint16, flags byte, rxExpected, rxLost uint32, fwdQueueMs uint16, fwdSlopeMsPerSec float64, hasOWD bool) [lossReportOOBLen]byte {
	var buf [lossReportOOBLen]byte
	buf[0] = lossReportMagic0
	buf[1] = lossReportMagic1
	buf[2] = lossReportVersion
	buf[3] = flags
	binary.BigEndian.PutUint16(buf[4:6], lossPermille)
	binary.BigEndian.PutUint32(buf[6:10], rxExpected)
	binary.BigEndian.PutUint32(buf[10:14], rxLost)
	if hasOWD {
		binary.BigEndian.PutUint16(buf[14:16], fwdQueueMs)
		scaled := math.Round(fwdSlopeMsPerSec * 10.0)
		if scaled < -3000 {
			scaled = -3000
		} else if scaled > 3000 {
			scaled = 3000
		}
		binary.BigEndian.PutUint16(buf[16:18], uint16(int16(scaled)))
	} else {
		binary.BigEndian.PutUint16(buf[14:16], owdQueueInvalid)
		binary.BigEndian.PutUint16(buf[16:18], 0)
	}
	return buf
}

// decodeLossReportOOB decodes an 18-byte receiver->sender physical loss + OWD report.
func decodeLossReportOOB(data []byte) (lossPermille uint16, flags byte, rxExpected, rxLost uint32, fwdQueueMs int32, fwdSlope float64, hasOWD bool, ok bool) {
	if len(data) != lossReportOOBLen || data[0] != lossReportMagic0 || data[1] != lossReportMagic1 || data[2] != lossReportVersion {
		return 0, 0, 0, 0, 0, 0, false, false
	}
	lossPermille = binary.BigEndian.Uint16(data[4:6])
	flags = data[3]
	rxExpected = binary.BigEndian.Uint32(data[6:10])
	rxLost = binary.BigEndian.Uint32(data[10:14])
	rawQ := binary.BigEndian.Uint16(data[14:16])
	if rawQ != owdQueueInvalid {
		fwdQueueMs = int32(rawQ)
		fwdSlope = float64(int16(binary.BigEndian.Uint16(data[16:18]))) / 10.0
		hasOWD = true
	}
	return lossPermille, flags, rxExpected, rxLost, fwdQueueMs, fwdSlope, hasOWD, true
}

// encodePathRTTOOB encodes a 6-byte sender->receiver bulk-packet min-SRTT hint.
// Older peers that only understand the 18-byte lossReportOOB frame ignore it safely.
func encodePathRTTOOB(minRTTMs uint16) [pathRTTOOBLen]byte {
	var buf [pathRTTOOBLen]byte
	buf[0] = pathRTTOOBMagic0
	buf[1] = pathRTTOOBMagic1
	buf[2] = pathRTTOOBVersion
	buf[3] = 0
	binary.BigEndian.PutUint16(buf[4:6], minRTTMs)
	return buf
}

// decodePathRTTOOB decodes a 6-byte sender->receiver bulk-packet min-SRTT hint.
func decodePathRTTOOB(data []byte) (minRTTMs int32, ok bool) {
	if len(data) != pathRTTOOBLen || data[0] != pathRTTOOBMagic0 || data[1] != pathRTTOOBMagic1 || data[2] != pathRTTOOBVersion {
		return 0, false
	}
	v := binary.BigEndian.Uint16(data[4:6])
	if v == 0 || v > 10000 {
		return 0, false
	}
	return int32(v), true
}
