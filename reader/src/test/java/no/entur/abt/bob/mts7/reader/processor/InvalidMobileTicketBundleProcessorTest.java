package no.entur.abt.bob.mts7.reader.processor;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructThumbprintKeyException;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.test.mtb.InvalidMobileTicketBundles;

/**
 * Verify the deliberately invalid Mobile Ticket Bundles (see {@linkplain InvalidMobileTicketBundles}) with the processors: each is either verified, or rejected
 * as a problem on the card side, with the expected exception (not wrapped in an ExecutionException, which is for problems with the verifier).
 */

public class InvalidMobileTicketBundleProcessorTest {

	private static InvalidMobileTicketBundles bundles;
	private static ParticipantPublicKeys issuers;
	private static ExecutorService executor;

	@BeforeAll
	public static void load() throws Exception {
		bundles = InvalidMobileTicketBundles.load();

		issuers = ParticipantPublicKeys.newBuilder()
				.withParticipant(bundles.issuer.toParticipantMetadata())
				.build();

		executor = Executors.newCachedThreadPool();
	}

	@AfterAll
	public static void shutdown() {
		executor.shutdownNow();
	}

	@TestFactory
	public Stream<DynamicTest> testTrustChain() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = new VerifyTrustChainMts7ProcessorFactory(issuers, executor, RevokedCards.notChecked());

		return bundles.cases.stream().map(c -> DynamicTest.dynamicTest(c.name, () -> {
			if (c.isTrustChainVerified()) {
				Mts7Card card = process(factory.create(), c);

				assertThat(card).isVerified();
				assertTrue(card.hasThumbprint());
			} else {
				assertThatRead(() -> process(factory.create(), c)).blamesTheCardOrTheReaderWith(c.trustChain);
			}
		}));
	}

	@TestFactory
	public Stream<DynamicTest> testKeyPair() throws Exception {
		VerifyKeyPairMts7ProcessorFactory factory = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked());

		return bundles.cases.stream().map(c -> DynamicTest.dynamicTest(c.name, () -> {
			if (c.isKeyPairVerified()) {
				Mts7Card card = process(factory.create(), c);

				assertThat(card).isVerifiedWithoutTrustChain();
				assertTrue(card.hasThumbprint());
			} else {
				assertThatRead(() -> process(factory.create(), c)).blamesTheCardOrTheReaderWith(c.keyPair);
			}
		}));
	}

	@Test
	public void testThumbprintWhichCannotBeCreatedIsNotInvalidCard() throws Exception {
		// the public key of a valid card can be created, so a thumbprint which cannot is a problem with the verifier
		ThumbprintFactory thumbprintFactory = failingThumbprintFactory();
		InvalidMobileTicketBundles.Case valid = bundles.getCase("valid");

		VerifyTrustChainMts7ProcessorFactory trustChainFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withExecutor(executor)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7ProcessorFactory keyPairFactory = new VerifyKeyPairMts7ProcessorFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(),
				new CBORMapper(), thumbprintFactory, executor, RevokedCards.notChecked());

		ExecutionException trustChain = assertThrows(ExecutionException.class, () -> process(trustChainFactory.create(), valid));
		assertInstanceOf(UnableToConstructThumbprintKeyException.class, trustChain.getCause());

		ExecutionException keyPair = assertThrows(ExecutionException.class, () -> process(keyPairFactory.create(), valid));
		assertInstanceOf(UnableToConstructThumbprintKeyException.class, keyPair.getCause());
	}

	@Test
	public void testThumbprintOfAnInvalidKeyIsInvalidCard() throws Exception {
		// a thumbprint which cannot be created because of the public key of the card is a problem on the card side (not expected after the key itself could
		// be created)
		ThumbprintFactory thumbprintFactory = cardSideFailingThumbprintFactory();
		InvalidMobileTicketBundles.Case valid = bundles.getCase("valid");

		VerifyTrustChainMts7ProcessorFactory trustChainFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withExecutor(executor)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7ProcessorFactory keyPairFactory = new VerifyKeyPairMts7ProcessorFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(),
				new CBORMapper(), thumbprintFactory, executor, RevokedCards.notChecked());

		assertThrows(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> process(trustChainFactory.create(), valid));
		assertThrows(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> process(keyPairFactory.create(), valid));
	}

	@Test
	public void testCardSideProblemIsReportedBeforeTheThumbprint() throws Exception {
		// without a token public key, neither the public key of the card nor the thumbprint can be created: the card is to blame
		ThumbprintFactory thumbprintFactory = failingThumbprintFactory();
		InvalidMobileTicketBundles.Case noTpk = bundles.getCase("no tpk");

		VerifyTrustChainMts7ProcessorFactory trustChainFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuers)
				.withExecutor(executor)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		VerifyKeyPairMts7ProcessorFactory keyPairFactory = new VerifyKeyPairMts7ProcessorFactory(new IccPublicKeyFactory(), new Mts7CardEnricher(),
				new CBORMapper(), thumbprintFactory, executor, RevokedCards.notChecked());

		assertThrows(InvalidCardMts7Exception.class, () -> process(trustChainFactory.create(), noTpk));
		assertThrows(InvalidCardMts7Exception.class, () -> process(keyPairFactory.create(), noTpk));
	}

	/**
	 * Give a processor the responses of the card of a case, as a reader which reads the card does, and have the processor verify them.
	 */

	private static Mts7Card process(Mts7Processor processor, InvalidMobileTicketBundles.Case c) throws Exception {
		processor.onSelectApplicationResponseApdu(bundles.selectApplicationResponseApdu(c));
		if (c.applicationRelatedDataResponse != null) {
			// before the MTB, as the reader sends it
			processor.onApplicationRelatedDataResponseApdu(c.applicationRelatedDataResponseApdu());
		}
		processor.onGetDataResponseApdu(c.getDataResponseApdu());
		processor.onInternalAuthenticateApdu(new CommandAPDU(0, 0, 0, 0, bundles.challengeBytes()).getBytes(), bundles.internalAuthenticateResponseApdu());
		processor.run();
		return processor.waitForVerify(0);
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
