package no.entur.abt.bob.mts7.test.atr;

import java.util.Arrays;

import javax.smartcardio.ATR;

public interface TagTypeDetector<R> {

	/** The answer to reset which a contactless reader makes up for a MIFARE DESFire EV1: 3B 81 80 01 80 80. */
	byte[] DESFIRE_EV1_ATR = { 0x3B, (byte) 0x81, (byte) 0x80, 0x01, (byte) 0x80, (byte) 0x80 };

	default TagType parseAtr(R reader, byte[] atrBytes) {

		// match against known 'important types' first
		if (Arrays.equals(atrBytes, DESFIRE_EV1_ATR)) {
			return TagType.DESFIRE_EV1;
		}

		ATR atr = new ATR(atrBytes);

		byte[] historicalBytes = atr.getHistoricalBytes();

		return parseHistoricalBytes(reader, historicalBytes);
	}

	TagType parseHistoricalBytes(R reader, byte[] historicalBytes);
}
