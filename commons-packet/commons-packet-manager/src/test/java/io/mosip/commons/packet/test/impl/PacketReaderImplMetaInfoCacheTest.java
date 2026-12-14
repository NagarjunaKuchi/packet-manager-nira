package io.mosip.commons.packet.test.impl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.Before;
import org.junit.Test;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.util.ReflectionTestUtils;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.commons.packet.dto.Packet;
import io.mosip.commons.packet.dto.PacketInfo;
import io.mosip.commons.packet.facade.PacketReader;
import io.mosip.commons.packet.impl.PacketReaderImpl;
import io.mosip.commons.packet.keeper.PacketKeeper;

/**
 * Reading all identity fields of a packet also fills the meta info cache entry that
 * PacketReader.getMetaInfo reads, so that call does not download the packet a second time.
 */
public class PacketReaderImplMetaInfoCacheTest {

	private static final String ID = "10001100010000620210101101010";
	private static final String SOURCE = "REGISTRATION_CLIENT";
	private static final String PROCESS = "NEW";

	private static final String ID_JSON = "{\"identity\":{\"fullName\":\"Alice\",\"age\":30}}";
	private static final String META_JSON_ID_PACKET = "{\"identity\":{\"metaData\":\"[1]\",\"capturedRegisteredDevices\":\"[]\"}}";
	private static final String META_JSON_EVIDENCE_PACKET = "{\"identity\":{\"metaData\":\"[2]\",\"operationsData\":\"[3]\"}}";

	private PacketReaderImpl reader;
	private PacketKeeper packetKeeper;
	private ConcurrentMapCacheManager cacheManager;

	@Before
	public void setUp() throws Exception {
		packetKeeper = mock(PacketKeeper.class);
		cacheManager = new ConcurrentMapCacheManager("packets");
		reader = new PacketReaderImpl();
		ReflectionTestUtils.setField(reader, "packetNames", "id,evidence");
		ReflectionTestUtils.setField(reader, "packetKeeper", packetKeeper);
		ReflectionTestUtils.setField(reader, "mapper", new ObjectMapper());
		ReflectionTestUtils.setField(reader, "cacheManager", cacheManager);
		ReflectionTestUtils.setField(reader, "warmMetaInfoCache", true);
		givenPackets(META_JSON_ID_PACKET, META_JSON_EVIDENCE_PACKET);
	}

	@Test
	public void getAllAlsoFillsTheCacheEntryThatGetMetaInfoReads() throws Exception {
		Map<String, Object> fields = reader.getAll(ID, SOURCE, PROCESS);
		assertEquals("Alice", fields.get("fullName"));

		try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
			context.registerBean(CacheManager.class, () -> cacheManager);
			context.register(CachingConfig.class);
			context.refresh();
			MetaInfoCaller caller = context.getBean(MetaInfoCaller.class);

			Map<String, String> metaInfo = caller.getMetaInfo(ID, SOURCE, PROCESS, false);

			assertEquals("the cached entry must be found, not read again", 0, caller.reads());
			// the first packet that has a key wins, like in getMetaInfo
			Map<String, String> expected = new LinkedHashMap<>();
			expected.put("metaData", "[1]");
			expected.put("capturedRegisteredDevices", "[]");
			expected.put("operationsData", "[3]");
			assertEquals(expected, metaInfo);
		}
	}

	@Test
	public void theCachedMetaInfoIsTheSameAsGetMetaInfoReturns() throws Exception {
		reader.getAll(ID, SOURCE, PROCESS);
		Cache.ValueWrapper cached = cacheManager.getCache("packets").get(
				java.util.Collections.singletonList("metaInfo-" + ID + "-" + SOURCE + "-" + PROCESS));
		assertNotNull("meta info should be cached under the key getMetaInfo uses", cached);

		assertEquals(reader.getMetaInfo(ID, SOURCE, PROCESS), cached.get());
	}

	@Test
	public void getAllReadsEachPacketOnceAndDoesNotNeedAnotherDownloadForMetaInfo() throws Exception {
		reader.getAll(ID, SOURCE, PROCESS);

		verify(packetKeeper, times(2)).getPacket(any(PacketInfo.class));
	}

	@Test
	public void facadeCachesGetMetaInfoWithTheSameKeyThatGetAllFills() throws Exception {
		Method method = PacketReader.class.getMethod("getMetaInfo", String.class, String.class, String.class,
				boolean.class);
		Cacheable cacheable = method.getAnnotation(Cacheable.class);

		assertNotNull(cacheable);
		assertEquals(PacketReader.META_INFO_CACHE_KEY, cacheable.key());
		assertEquals("packets", cacheable.value()[0]);
	}

	@Test
	public void nothingIsCachedWhenWarmingIsSwitchedOff() throws Exception {
		ReflectionTestUtils.setField(reader, "warmMetaInfoCache", false);

		Map<String, Object> fields = reader.getAll(ID, SOURCE, PROCESS);

		assertEquals("Alice", fields.get("fullName"));
		assertTrue(((ConcurrentMapCacheManager) cacheManager).getCache("packets") != null);
		assertNull(cacheManager.getCache("packets").get(
				java.util.Collections.singletonList("metaInfo-" + ID + "-" + SOURCE + "-" + PROCESS)));
	}

	@Test
	public void fieldsAreStillReturnedWhenThereIsNoCacheManager() throws Exception {
		ReflectionTestUtils.setField(reader, "cacheManager", null);

		Map<String, Object> fields = reader.getAll(ID, SOURCE, PROCESS);

		assertEquals("Alice", fields.get("fullName"));
		assertEquals(30, fields.get("age"));
	}

	@Test
	public void unreadableMetaInfoDoesNotBreakTheFieldsAndIsNotCached() throws Exception {
		givenPackets("this is not json", META_JSON_EVIDENCE_PACKET);

		Map<String, Object> fields = reader.getAll(ID, SOURCE, PROCESS);

		assertEquals("Alice", fields.get("fullName"));
		assertNull(cacheManager.getCache("packets").get(
				java.util.Collections.singletonList("metaInfo-" + ID + "-" + SOURCE + "-" + PROCESS)));
	}

	@Test
	public void aMissingSourceDoesNotBreakTheFieldsAndIsNotCached() throws Exception {
		Map<String, Object> fields = reader.getAll(ID, null, PROCESS);

		assertEquals("Alice", fields.get("fullName"));
		assertNull(cacheManager.getCache("packets").get(
				java.util.Collections.singletonList("metaInfo-" + ID + "-null-" + PROCESS)));
	}

	// ---- helpers ----

	private void givenPackets(String idPacketMeta, String evidencePacketMeta) throws Exception {
		Packet idPacket = packet(ID_JSON, idPacketMeta);
		Packet evidencePacket = packet("{\"identity\":{\"extra\":\"x\"}}", evidencePacketMeta);
		when(packetKeeper.getPacket(any(PacketInfo.class))).thenAnswer(invocation -> {
			PacketInfo info = invocation.getArgument(0);
			return "id".equals(info.getPacketName()) ? idPacket : evidencePacket;
		});
	}

	private static Packet packet(String idJson, String metaJson) throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
			zip.putNextEntry(new ZipEntry("ID.json"));
			zip.write(idJson.getBytes(StandardCharsets.UTF_8));
			zip.closeEntry();
			zip.putNextEntry(new ZipEntry("PACKET_META_INFO.json"));
			zip.write(metaJson.getBytes(StandardCharsets.UTF_8));
			zip.closeEntry();
		}
		Packet packet = new Packet();
		packet.setPacket(bytes.toByteArray());
		return packet;
	}

	/** Has the same @Cacheable attributes and parameter names as PacketReader.getMetaInfo. */
	static class MetaInfoCaller {
		private final AtomicInteger reads = new AtomicInteger();

		public int reads() {
			return reads.get();
		}

		@Cacheable(value = "packets", key = PacketReader.META_INFO_CACHE_KEY, condition = "#bypassCache == false")
		public Map<String, String> getMetaInfo(String id, String source, String process, boolean bypassCache) {
			reads.incrementAndGet();
			return new LinkedHashMap<>();
		}
	}

	@Configuration
	@EnableCaching
	static class CachingConfig {
		@Bean
		MetaInfoCaller metaInfoCaller() {
			return new MetaInfoCaller();
		}
	}
}
