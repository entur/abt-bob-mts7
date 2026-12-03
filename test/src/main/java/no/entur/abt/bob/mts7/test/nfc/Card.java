package no.entur.abt.bob.mts7.test.nfc;

import java.io.IOException;

public interface Card {

	public byte[] transceive(byte[] data) throws IOException;

}
