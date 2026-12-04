package no.entur.abt.bob.mts7.test.util;

import java.util.Random;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * 
 * Factory of a {@linkplain Random} which is not random: its bytes are the ones which it is made with, every time, so that the challenge of a read is known.
 * 
 */

public class MockRandomFactory {

	public static Random newInstance(String input) {
		return newInstance(ByteArrayHexStringConverter.hexStringToByteArray(input));
	}

	public static Random newInstance(byte[] randomBytes) {
		byte[] copy = randomBytes.clone();

		return new Random() {

			private static final long serialVersionUID = 1L;

			@Override
			public void nextBytes(byte[] bytes) {
				if (bytes.length != copy.length) {
					throw new IllegalStateException();
				}
				System.arraycopy(copy, 0, bytes, 0, copy.length);
			}
		};
	}

}
