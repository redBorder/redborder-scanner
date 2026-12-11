package fingerprint

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"redborder-scanner/internal/checks"
)

// pgSSLRequest is the PostgreSQL 8-byte SSLRequest startup packet
// (length=8, code=80877103 / 0x04d2162f).
var pgSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

func (a *analyzer) postgresql() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if _, err := c.Write(pgSSLRequest); err != nil {
		return false
	}
	var reply [1]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return false
	}
	switch reply[0] {
	case 'S':
		a.res.Service.Name = "postgresql"
		a.res.Service.Product = "PostgreSQL"
		a.upgradeStartTLS(c, a.dialPostgresStartTLS)
		return true
	case 'N':
		a.res.Service.Name = "postgresql"
		a.res.Service.Product = "PostgreSQL"
		if a.res.Service.Extra == nil {
			a.res.Service.Extra = map[string]string{}
		}
		a.res.Service.Extra["ssl"] = "disabled"
		return true
	default:
		return false
	}
}

func (a *analyzer) dialPostgresStartTLS() (net.Conn, error) {
	c, err := a.dial()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))
	if _, err := c.Write(pgSSLRequest); err != nil {
		c.Close()
		return nil, err
	}
	var reply [1]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != 'S' {
		c.Close()
		return nil, errors.New("postgresql: SSLRequest rejected")
	}
	return c, nil
}

// ---------------------------------------------------------------------
// MongoDB wire protocol (OP_MSG / BSON)
// ---------------------------------------------------------------------

const (
	mongoOpReply = 1
	mongoOpMsg   = 2013
	mongoMaxMsg  = 1 << 20
)

func (a *analyzer) mongodb() bool {
	c, err := a.dial()
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(a.o.ReadTimeout))

	helloDoc := encodeBSONDoc(
		bsonInt32("hello", 1),
		bsonString("$db", "admin"),
	)
	hello := mongoCommand(c, 1, helloDoc)
	if hello == nil {
		return false
	}
	_, hasIsMaster := hello["ismaster"]
	_, hasPrimary := hello["isWritablePrimary"]
	_, hasWire := hello["maxWireVersion"]
	if !hasIsMaster && !hasPrimary && !hasWire {
		return false
	}
	a.res.Service.Name = "mongodb"
	a.res.Service.Product = "MongoDB"

	buildInfoDoc := encodeBSONDoc(
		bsonInt32("buildInfo", 1),
		bsonString("$db", "admin"),
	)
	bi := mongoCommand(c, 2, buildInfoDoc)
	if bi == nil || !bsonOK(bi) {
		return true
	}
	if ver, ok := bi["version"].(string); ok && ver != "" {
		a.res.Service.Version = ver
		a.res.Service.CPE = appendCPE(a.res.Service.CPE, makeCPE("a", "mongodb", "mongodb", ver))
	}

	listDBDoc := encodeBSONDoc(
		bsonInt32("listDatabases", 1),
		bsonBool("nameOnly", true),
		bsonString("$db", "admin"),
	)
	ld := mongoCommand(c, 3, listDBDoc)
	if ld != nil && bsonOK(ld) {
		ev := "MongoDB answered listDatabases without authentication."
		if a.res.Service.Version != "" {
			ev = fmt.Sprintf("MongoDB %s answered listDatabases without authentication.", a.res.Service.Version)
		}
		a.finding(checks.MongoDBNoAuth, ev)
	}
	return true
}

func mongoCommand(c net.Conn, reqID int32, doc []byte) map[string]any {
	pkt := buildMongoOPMsg(reqID, doc)
	if _, err := c.Write(pkt); err != nil {
		return nil
	}
	return readMongoReply(c)
}

func buildMongoOPMsg(reqID int32, doc []byte) []byte {
	msgLen := 21 + len(doc)
	pkt := make([]byte, msgLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(msgLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], mongoOpMsg)
	binary.LittleEndian.PutUint32(pkt[16:20], 0) // flagBits
	pkt[20] = 0                                   // section kind 0 (Body)
	copy(pkt[21:], doc)
	return pkt
}

func readMongoReply(c net.Conn) map[string]any {
	var hdr [16]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil
	}
	msgLen := int(int32(binary.LittleEndian.Uint32(hdr[0:4])))
	opCode := int32(binary.LittleEndian.Uint32(hdr[12:16]))
	if msgLen < 21 || msgLen > mongoMaxMsg {
		return nil
	}
	if opCode != mongoOpMsg && opCode != mongoOpReply {
		return nil
	}
	payload := make([]byte, msgLen-16)
	if _, err := io.ReadFull(c, payload); err != nil {
		return nil
	}
	switch opCode {
	case mongoOpMsg:
		if len(payload) < 5 {
			return nil
		}
		flagBits := binary.LittleEndian.Uint32(payload[0:4])
		if flagBits&1 != 0 { // checksumPresent
			if len(payload) < 9 {
				return nil
			}
			payload = payload[:len(payload)-4]
		}
		if payload[4] != 0 {
			return nil
		}
		return parseBSONTopLevel(payload[5:])
	case mongoOpReply:
		if len(payload) < 25 {
			return nil
		}
		numReturned := int32(binary.LittleEndian.Uint32(payload[16:20]))
		if numReturned < 1 {
			return nil
		}
		return parseBSONTopLevel(payload[20:])
	default:
		return nil
	}
}

func bsonOK(m map[string]any) bool {
	switch v := m["ok"].(type) {
	case float64:
		return v == 1
	case int32:
		return v == 1
	case int64:
		return v == 1
	case bool:
		return v
	}
	return false
}

func encodeBSONDoc(elems ...[]byte) []byte {
	bodyLen := 0
	for _, e := range elems {
		bodyLen += len(e)
	}
	total := 4 + bodyLen + 1
	out := make([]byte, 4, total)
	binary.LittleEndian.PutUint32(out[0:4], uint32(total))
	for _, e := range elems {
		out = append(out, e...)
	}
	out = append(out, 0)
	return out
}

func bsonInt32(key string, v int32) []byte {
	b := make([]byte, 1+len(key)+1+4)
	b[0] = 0x10
	copy(b[1:], key)
	binary.LittleEndian.PutUint32(b[1+len(key)+1:], uint32(v))
	return b
}

func bsonString(key, v string) []byte {
	b := make([]byte, 1+len(key)+1+4+len(v)+1)
	b[0] = 0x02
	copy(b[1:], key)
	off := 1 + len(key) + 1
	binary.LittleEndian.PutUint32(b[off:off+4], uint32(len(v)+1))
	copy(b[off+4:], v)
	return b
}

func bsonBool(key string, v bool) []byte {
	b := make([]byte, 1+len(key)+1+1)
	b[0] = 0x08
	copy(b[1:], key)
	if v {
		b[len(b)-1] = 1
	}
	return b
}

// parseBSONTopLevel decodes top-level scalar fields from a single BSON document
// with strict bounds checks so malformed or truncated input never panics.
func parseBSONTopLevel(doc []byte) map[string]any {
	if len(doc) < 5 {
		return nil
	}
	docLen := int(int32(binary.LittleEndian.Uint32(doc[0:4])))
	if docLen < 5 || docLen > len(doc) || doc[docLen-1] != 0 {
		return nil
	}
	end := docLen - 1
	out := map[string]any{}
	pos := 4
	for pos < end {
		elemType := doc[pos]
		pos++
		nul := bytes.IndexByte(doc[pos:end], 0)
		if nul < 0 {
			return nil
		}
		key := string(doc[pos : pos+nul])
		pos += nul + 1

		switch elemType {
		case 0x01: // double
			if end-pos < 8 {
				return nil
			}
			out[key] = math.Float64frombits(binary.LittleEndian.Uint64(doc[pos : pos+8]))
			pos += 8
		case 0x02, 0x0d, 0x0e: // UTF-8 string, JS code, symbol
			if end-pos < 4 {
				return nil
			}
			slen := int(int32(binary.LittleEndian.Uint32(doc[pos : pos+4])))
			pos += 4
			if slen < 1 || slen > end-pos {
				return nil
			}
			if elemType == 0x02 {
				out[key] = string(doc[pos : pos+slen-1])
			}
			pos += slen
		case 0x03, 0x04: // embedded document, array
			if end-pos < 4 {
				return nil
			}
			subLen := int(int32(binary.LittleEndian.Uint32(doc[pos : pos+4])))
			if subLen < 5 || subLen > end-pos {
				return nil
			}
			pos += subLen
		case 0x05: // binary
			if end-pos < 5 {
				return nil
			}
			blen := int(int32(binary.LittleEndian.Uint32(doc[pos : pos+4])))
			pos += 5
			if blen < 0 || blen > end-pos {
				return nil
			}
			pos += blen
		case 0x06, 0x0a, 0x7f, 0xff: // undefined, null, maxKey, minKey
			// zero-length value
		case 0x07: // ObjectId
			if end-pos < 12 {
				return nil
			}
			pos += 12
		case 0x08: // boolean
			if end-pos < 1 {
				return nil
			}
			out[key] = doc[pos] != 0
			pos++
		case 0x09, 0x11, 0x12: // UTC datetime, timestamp, int64
			if end-pos < 8 {
				return nil
			}
			if elemType == 0x12 {
				out[key] = int64(binary.LittleEndian.Uint64(doc[pos : pos+8]))
			}
			pos += 8
		case 0x0b: // regex (two C-strings)
			n1 := bytes.IndexByte(doc[pos:end], 0)
			if n1 < 0 {
				return nil
			}
			pos += n1 + 1
			n2 := bytes.IndexByte(doc[pos:end], 0)
			if n2 < 0 {
				return nil
			}
			pos += n2 + 1
		case 0x0c: // DBPointer (deprecated: string + 12-byte ObjectId)
			if end-pos < 4 {
				return nil
			}
			slen := int(int32(binary.LittleEndian.Uint32(doc[pos : pos+4])))
			pos += 4
			if slen < 1 || slen > end-pos || end-pos-slen < 12 {
				return nil
			}
			pos += slen + 12
		case 0x0f: // JavaScript code w/ scope (int32 total length)
			if end-pos < 4 {
				return nil
			}
			clen := int(int32(binary.LittleEndian.Uint32(doc[pos : pos+4])))
			if clen < 5 || clen > end-pos {
				return nil
			}
			pos += clen
		case 0x10: // int32
			if end-pos < 4 {
				return nil
			}
			out[key] = int32(binary.LittleEndian.Uint32(doc[pos : pos+4]))
			pos += 4
		case 0x13: // decimal128
			if end-pos < 16 {
				return nil
			}
			pos += 16
		default:
			return nil
		}
	}
	return out
}
