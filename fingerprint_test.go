package nmap

import (
	"bytes"
	"github.com/dlclark/regexp2"
	"github.com/iami317/logx"
	"github.com/stretchr/testify/suite"
	"testing"
)

func TestVersionDetector(t *testing.T) {
	suite.Run(t, new(versionDetectorTest))
}

type versionDetectorTest struct{ suite.Suite }

func (v *versionDetectorTest) TestFunc() {
	assert := v.Require()
	var buf bytes.Buffer
	detector := &VersionDetector{}

	raw := "1abc\n\t\v\x0ad 21_2_3_4 3\x01 4\x01\x02 5\x01\x02\x03 6\x01\x02\x03\x04 7\x01\x02\x03\x04\x05 8\x01\x02\x03\x04\x05\x06 9\x01\x02\x03\x04\x05\x06\x07 10\x01\x02\x03\x04\x05\x06\x07\x08"
	re := regexp2.MustCompile(`1(.*?) 2(.*?) 3(.*?) 4(.*?) 5(.*?) 6(.*?) 7(.*?) 8(.*?) 9(.*?) 10(.*)`, regexp2.Singleline)
	match, err := re.FindStringMatch(raw)
	assert.Nil(err)
	assert.Equal(11, match.GroupCount())

	assert.Nil(detector.funcToPrintable([]interface{}{1}, match, &buf))
	assert.Equal("abcd", buf.String())
	assert.NotNil(detector.funcToPrintable([]interface{}{"1"}, match, &buf))
	assert.NotNil(detector.funcToPrintable([]interface{}{100}, match, &buf))
	buf.Reset()

	assert.Nil(detector.funcSubString([]interface{}{2, "_", "."}, match, &buf))
	assert.NotNil(detector.funcSubString([]interface{}{2, "."}, match, &buf))
	assert.NotNil(detector.funcSubString([]interface{}{100, "_", "."}, match, &buf))
	assert.Equal("1.2.3.4", buf.String())
	buf.Reset()

	// result from python `int.from_bytes()`
	for index, result := range map[int][2]string{
		3:  {"1", "1"},
		4:  {"258", "513"},
		5:  {"66051", "197121"},
		6:  {"16909060", "67305985"},
		7:  {"4328719365", "21542142465"},
		8:  {"1108152157446", "6618611909121"},
		9:  {"283686952306183", "1976943448883713"},
		10: {"72623859790382856", "578437695752307201"},
	} {
		assert.Nil(detector.funcUnpackToInt([]interface{}{index, ">"}, match, &buf))
		assert.Equal(result[0], buf.String(), match.GroupByNumber(index).Runes())
		buf.Reset()
		assert.Nil(detector.funcUnpackToInt([]interface{}{index, "<"}, match, &buf))
		assert.Equal(result[1], buf.String(), match.GroupByNumber(index).Runes())
		buf.Reset()
	}
}

func (v *versionDetectorTest) TestProcessSubMatch() {
	assert := v.Require()
	detector := &VersionDetector{}
	detector.SetLogger(logx.Default)
	raw := "11.1.2 2MS Windows 3\x01abc\n\vd 41@2@3 5\x00\x01"
	re := regexp2.MustCompile(`1(.*?) 2(.*?) 3(.*?) 4(.*?) 5(.*)`, regexp2.Singleline)
	m, err := re.FindStringMatch(raw)
	assert.Nil(err)
	assert.NotNil(m)

	var universalKey string
	var universalValue string
	for k, v := range map[string]string{
		// $i
		"Version: $1 end": "Version: 1.1.2 end",
		"V$1$2E$4":        "V1.1.2MS WindowsE1@2@3",

		// $P(i)
		"S$P(3)E":           "SabcdE",
		"$P(3)S$P(3)E$P(3)": "abcdSabcdEabcd",

		// $SUBST(i,"","")
		`a$SUBST(1,".","_")b`:                     "a1_1_2b",
		`$SUBST(1, ".", "_")ad$SUBST(4, "@",".")`: "1_1_2ad1.2.3",

		// $I(i)
		`V: $I(5, ">")$I(5,"<")a`: "V: 1256a",
		`V: $I(5, "<")$I(5,">")a`: "V: 2561a",
	} {
		universalKey += k
		universalValue += v
		assert.Equal(v, detector.processSubMatch(k, m))
	}
	assert.Equal(universalValue, detector.processSubMatch(universalKey, m))

	assert.Equal("$ss([]interface {}{interface {}(nil)})", detector.processSubMatch(`$ss()$P`, m))
}
