package nmap

import (
	"github.com/stretchr/testify/suite"
	"testing"
)

func TestRangePort(t *testing.T) {
	suite.Run(t, new(rangePortTest))
}

type rangePortTest struct{ suite.Suite }

func (r *rangePortTest) TestRangePortParse() {
	assert := r.Require()

	raw := "24,80,443,80, 445-500,23-25,3"
	ports, err := ParseRangePort(raw, TCP)
	assert.Nil(err)
	assert.Equal([]int{3, 80, 443}, ports.singleTCP)
	assert.Equal([][2]int{{445, 500}, {23, 25}}, ports.segmentTCP)
	assert.Zero(len(ports.singleUDP))
	assert.Zero(len(ports.segmentUDP))
	assert.True(ports.InTCP(3))
	assert.True(ports.InTCP(80))
	assert.True(ports.InTCP(443))
	assert.True(ports.InTCP(445))
	assert.True(ports.InTCP(500))
	assert.True(ports.InTCP(460))
	assert.True(ports.InTCP(23))
	assert.True(ports.InTCP(25))
	assert.True(ports.InTCP(24))
	assert.False(ports.InTCP(9000))

	raw = "T:24,U:80,S:443,T:445-500,T:8000, U:34-1000,T:667-668,U:10-23,76"
	ports, err = ParseRangePort(raw, TCP)
	assert.Nil(err)
	assert.Equal([]int{24, 76, 8000}, ports.singleTCP)
	assert.Equal([]int{}, ports.singleUDP)
	assert.Equal([][2]int{{445, 500}, {667, 668}}, ports.segmentTCP)
	assert.Equal([][2]int{{34, 1000}, {10, 23}}, ports.segmentUDP)
	assert.True(ports.InTCP(24))
	assert.True(ports.InTCP(490))
	assert.True(ports.InUDP(445))
	assert.True(ports.InUDP(34))
	assert.True(ports.InUDP(23))
	assert.True(ports.InUDP(11))
	assert.False(ports.InUDP(10001))

	raw = "23-24"
	ports, err = ParseRangePort(raw, TCP)
	assert.Nil(err)
	assert.True(ports.InTCP(23))
	assert.True(ports.InTCP(24))
	assert.False(ports.InUDP(23))

	raw = "23-24"
	ports, err = ParseRangePort(raw, UDP)
	assert.Nil(err)
	assert.True(ports.InUDP(23))
	assert.True(ports.InUDP(24))
	assert.False(ports.InTCP(24))

	raw = "24-23"
	ports, err = ParseRangePort(raw, UDP)
	assert.NotNil(err)
	assert.Nil(ports)

	raw = "-1"
	ports, err = ParseRangePort(raw, TCP)
	assert.NotNil(err)
	assert.Nil(ports)
}
