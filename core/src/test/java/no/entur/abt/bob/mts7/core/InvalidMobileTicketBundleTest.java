package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import no.entur.abt.bob.mts7.api.Mts7Card;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.test.mtb.InvalidMobileTicketBundles;

/**
 * Verify the deliberately invalid Mobile Ticket Bundles (see {@linkplain InvalidMobileTicketBundles}) with the card factories: each is either verified, or
 * rejected as a problem on the card side, with the expected exception.
 */

public class InvalidMobileTicketBundleTest {

	// the cases where only alg, the algorithm of the issuer signature, is missing or not as in MTS1
	private static final Set<String> ISSUER_SIGNATURE_ALGORITHM_ONLY = new HashSet<>(Arrays.asList("no alg", "empty alg", "unknown alg"));

	// the cases where only the major version of the bundle is missing
	private static final Set<String> MAJOR_VERSION_ONLY = new HashSet<>(Arrays.asList("no v"));

	private static InvalidMobileTicketBundles bundles;
	private static ParticipantPublicKeys issuers;

	@BeforeAll
	public static void load() throws Exception {
		bundles = InvalidMobileTicketBundles.load();

		issuers = ParticipantPublicKeys.newBuilder()
				.withParticipant(bundles.issuer.toParticipantMetadata())
				.build();
	}

	@TestFactory
	public Stream<DynamicTest> testTrustChain() throws Exception {
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(issuers, RevokedCards.notChecked());

		return bundles.cases.stream().map(c -> DynamicTest.dynamicTest(c.name, () -> {
			// what a reader which read the card of the case would have recorded
			Mts7ApduExchanges exchanges = bundles.exchanges(c);

			if (c.isTrustChainVerified()) {
				Mts7Card card = factory.create(exchanges);

				assertThat(card).isVerified();
				assertTrue(card.hasThumbprint());
			} else {
				assertThatRead(() -> factory.create(exchanges)).blamesTheCardOrTheReaderWith(c.trustChain);
			}
		}));
	}

	@TestFactory
	public Stream<DynamicTest> testKeyPair() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		return bundles.cases.stream().map(c -> DynamicTest.dynamicTest(c.name, () -> {
			Mts7ApduExchanges exchanges = bundles.exchanges(c);

			if (c.isKeyPairVerified()) {
				Mts7Card card = factory.create(exchanges);

				assertThat(card).isVerifiedWithoutTrustChain();
				assertTrue(card.hasThumbprint());
			} else {
				assertThatRead(() -> factory.create(exchanges)).blamesTheCardOrTheReaderWith(c.keyPair);
			}
		}));
	}

	@TestFactory
	public Stream<DynamicTest> testLenient() throws Exception {
		LenientMts7CardFactory factory = new LenientMts7CardFactory();

		// never throws, and verifies the key pair as far as it can, also if the select application response is not valid (those cases have a valid bundle),
		// or the algorithm of the issuer signature or the major version of the bundle is not (they say nothing about the key of the card)
		return bundles.cases.stream().map(c -> DynamicTest.dynamicTest(c.name, () -> {
			Mts7Card card = factory.create(new LenientMts7ApduPayloadsFactory().createCard(bundles.exchanges(c)));

			boolean selectApplicationResponseOnly = c.selectApplicationResponse != null;
			boolean issuerSignatureAlgorithmOnly = ISSUER_SIGNATURE_ALGORITHM_ONLY.contains(c.name);
			boolean majorVersionOnly = MAJOR_VERSION_ONLY.contains(c.name);
			assertEquals(
					selectApplicationResponseOnly || issuerSignatureAlgorithmOnly || majorVersionOnly || c.isKeyPairVerified(),
					card.isVerifiedPrivateKeyPresent());
			assertThat(card).hasNotVerifiedTrustChain();
		}));
	}

	@Test
	public void testThumbprintWhichCannotBeCreatedIsNotInvalidCard() throws Exception {
		// the public key of a valid card can be created, so a thumbprint which cannot is a problem with the verifier
		ThumbprintFactory thumbprintFactory = failingThumbprintFactory();
		Mts7ApduExchanges exchanges = bundles.exchanges(bundles.getCase("valid"));

		VerifyMts7CardFactory trustChain = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7CardFactory keyPair = new VerifyKeyPairMts7CardFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(), new CBORMapper(),
				thumbprintFactory, RevokedCards.notChecked());

		assertThrows(UnableToConstructThumbprintKeyException.class, () -> trustChain.create(exchanges));
		assertThrows(UnableToConstructThumbprintKeyException.class, () -> keyPair.create(exchanges));
	}

	@Test
	public void testThumbprintOfAnInvalidKeyIsInvalidCard() throws Exception {
		// a thumbprint which cannot be created because of the public key of the card is a problem on the card side (not expected after the key itself could
		// be created)
		ThumbprintFactory thumbprintFactory = cardSideFailingThumbprintFactory();
		Mts7ApduExchanges exchanges = bundles.exchanges(bundles.getCase("valid"));

		VerifyMts7CardFactory trustChain = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7CardFactory keyPair = new VerifyKeyPairMts7CardFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(), new CBORMapper(),
				thumbprintFactory, RevokedCards.notChecked());

		assertThrows(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> trustChain.create(exchanges));
		assertThrows(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> keyPair.create(exchanges));
	}

	@Test
	public void testCardSideProblemIsReportedBeforeTheThumbprint() throws Exception {
		// without a token public key, neither the public key of the card nor the thumbprint can be created: the card is to blame
		ThumbprintFactory thumbprintFactory = failingThumbprintFactory();
		Mts7ApduExchanges exchanges = bundles.exchanges(bundles.getCase("no tpk"));

		VerifyMts7CardFactory trustChain = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7CardFactory keyPair = new VerifyKeyPairMts7CardFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(), new CBORMapper(),
				thumbprintFactory, RevokedCards.notChecked());

		assertThrows(InvalidCardMts7Exception.class, () -> trustChain.create(exchanges));
		assertThrows(InvalidCardMts7Exception.class, () -> keyPair.create(exchanges));
	}

	// fails as with a problem with the verifier (the digest algorithm is checked when the factory is created, so this is not expected to happen)
	private static ThumbprintFactory failingThumbprintFactory() throws Exception {
		return new ThumbprintFactory(null) {
			@Override
			public byte[] create(IssuerSignatureProtectedHeader header) throws UnableToConstructThumbprintKeyException {
				throw new UnableToConstructThumbprintKeyException("Broken");
			}
		};
	}

	// fails as with a problem with the public key of the card
	private static ThumbprintFactory cardSideFailingThumbprintFactory() throws Exception {
		return new ThumbprintFactory(null) {
			@Override
			public byte[] create(IssuerSignatureProtectedHeader header) throws NonCompliantIccKeyInvalidCardMts7Exception {
				throw new NonCompliantIccKeyInvalidCardMts7Exception("Broken");
			}
		};
	}

}
