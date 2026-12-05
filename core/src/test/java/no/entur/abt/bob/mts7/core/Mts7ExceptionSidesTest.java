package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIccKeyException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;

/**
 * Each exception is a problem of exactly one side: the card, the reader, or us.
 */

public class Mts7ExceptionSidesTest {

	private static final Class<?>[] SIDES = { InvalidCardMts7Exception.class, ReaderMts7Exception.class, VerifierMts7Exception.class };

	private static void assertSide(Class<?> expected, Class<?>... exceptions) {
		for (Class<?> c : exceptions) {
			List<Class<?>> sides = new ArrayList<>();
			for (Class<?> side : SIDES) {
				if (side.isAssignableFrom(c)) {
					sides.add(side);
				}
			}
			assertEquals(Collections.singletonList(expected), sides, c.getName());
		}
	}

	@Test
	public void testCardSide() {
		assertSide(InvalidCardMts7Exception.class, NonCompliantIccKeyInvalidCardMts7Exception.class, KeyPairInvalidCardMts7Exception.class,
				TrustChainInvalidCardMts7Exception.class, UnknownIssuerKeyInvalidCardMts7Exception.class, UnexpectedCardResponseException.class,
				UnableToSelectApplicationException.class, UnsupportedElementEncodingMts7Exception.class);
	}

	@Test
	public void testReaderSide() {
		assertSide(ReaderMts7Exception.class, MissingCardCommandsException.class, InsufficientCardCommandsException.class, UnexpectedCardCommandException.class,
				MalformedCardCommandException.class, MalformedCardResponseException.class);
	}

	@Test
	public void testOurSide() {
		assertSide(VerifierMts7Exception.class, UnableToConstructIssuerKeyException.class, NoSuchAlgorithmMts7Exception.class,
				UnableToConstructThumbprintKeyException.class, UnableToConstructIccKeyException.class, OutdatedIssuerKeysException.class);
	}

}
