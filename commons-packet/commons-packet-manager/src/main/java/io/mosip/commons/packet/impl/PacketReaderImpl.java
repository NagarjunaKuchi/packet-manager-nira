package io.mosip.commons.packet.impl;

import static io.mosip.commons.packet.constants.PacketManagerConstants.FORMAT;
import static io.mosip.commons.packet.constants.PacketManagerConstants.ID;
import static io.mosip.commons.packet.constants.PacketManagerConstants.IDENTITY;
import static io.mosip.commons.packet.constants.PacketManagerConstants.LABEL;
import static io.mosip.commons.packet.constants.PacketManagerConstants.META_INFO_OPERATIONS_DATA;
import static io.mosip.commons.packet.constants.PacketManagerConstants.REFNUMBER;
import static io.mosip.commons.packet.constants.PacketManagerConstants.TYPE;
import static io.mosip.commons.packet.constants.PacketManagerConstants.VALUE;

import java.io.IOException;
import java.io.InputStream;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.mosip.commons.packet.facade.PacketReader;
import io.mosip.kernel.biometrics.constant.BiometricType;
import io.mosip.kernel.core.util.JsonUtils;
import org.apache.commons.collections4.CollectionUtils;
import org.apache.commons.collections4.ListUtils;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.ArrayUtils;
import org.apache.commons.lang3.StringUtils;
import org.assertj.core.util.Lists;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cloud.context.config.annotation.RefreshScope;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.commons.packet.constants.PacketManagerConstants;
import io.mosip.commons.packet.dto.Document;
import io.mosip.commons.packet.dto.Packet;
import io.mosip.commons.packet.dto.PacketInfo;
import io.mosip.commons.packet.exception.ApiNotAccessibleException;
import io.mosip.commons.packet.exception.GetAllIdentityException;
import io.mosip.commons.packet.exception.GetAllMetaInfoException;
import io.mosip.commons.packet.exception.GetBiometricException;
import io.mosip.commons.packet.exception.GetDocumentException;
import io.mosip.commons.packet.exception.PacketDecryptionFailureException;
import io.mosip.commons.packet.exception.PacketKeeperException;
import io.mosip.commons.packet.exception.PacketValidationFailureException;
import io.mosip.commons.packet.keeper.PacketKeeper;
import io.mosip.commons.packet.spi.IPacketReader;
import io.mosip.commons.packet.util.IdSchemaUtils;
import io.mosip.commons.packet.util.PacketManagerHelper;
import io.mosip.commons.packet.util.PacketManagerLogger;
import io.mosip.commons.packet.util.PacketValidator;
import io.mosip.commons.packet.util.ZipUtils;
import io.mosip.kernel.biometrics.commons.CbeffValidator;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.BiometricRecord;
import io.mosip.kernel.core.exception.BaseCheckedException;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.core.exception.ExceptionUtils;
import io.mosip.kernel.core.logger.spi.Logger;


@RefreshScope
@Component
public class PacketReaderImpl implements IPacketReader {

	private static final Logger LOGGER = PacketManagerLogger.getLogger(PacketReaderImpl.class);

	private static final String PACKETS_CACHE = "packets";

	/** Same expression the PacketReader facade uses to cache getMetaInfo, so the key is built the same way. */
	private static final Expression META_INFO_CACHE_KEY = new SpelExpressionParser()
			.parseExpression(PacketReader.META_INFO_CACHE_KEY);

	@Value("${mosip.commons.packetnames}")
	private String packetNames;

	/**
	 * When true, reading the identity fields of a packet also fills the meta info cache entry, because
	 * both come out of the same downloaded and decrypted packet. Set to false to switch it off.
	 */
	@Value("${mosip.commons.packet.metainfo.cache.warm:true}")
	private boolean warmMetaInfoCache;

	@Autowired(required = false)
	private CacheManager cacheManager;

	@Autowired
	private PacketReader packetReader;

	@Autowired
	private PacketKeeper packetKeeper;

	@Autowired
	private ObjectMapper mapper;

	@Autowired
	private IdSchemaUtils idSchemaUtils;

	@Autowired
	private PacketValidator packetValidator;

	/**
	 * Perform packet validations and audit errors. List of validations - 1. schema
	 * & idobject reference validation 2. files validation 3. decrypted packet
	 * checksum validation 4. cbeff validation 5. document validation
	 *
	 *
	 * @param id
	 * @param process
	 * @return
	 */
	@Override
	public boolean validatePacket(String id, String source, String process) {
		try {
			return packetValidator.validate(id, source, process);
		} catch (Exception e) {
			LOGGER.error(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Packet Validation exception : " + ExceptionUtils.getStackTrace(e));
			if (e instanceof BaseCheckedException)
				throw new PacketValidationFailureException(((BaseCheckedException) e).getMessage(), e);
			else
				throw new PacketValidationFailureException((e).getMessage(), e);
		}
	}

	/**
	 * return data from idobject of all 3 subpackets
	 *
	 * @param id
	 * @param process
	 * @return
	 */
	@Override
	@Cacheable(value = "packets", key = "{'allFields'.concat('-').concat(#id).concat('-').concat(#process)}")
	public Map<String, Object> getAll(String id, String source, String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"Getting all fields :: enrtry");
		Map<String, Object> finalMap = new LinkedHashMap<>();
		String[] sourcePacketNames = packetNames.split(",");
		// null once the meta info could not be read from every packet, then nothing is cached for it
		Map<String, String> metaInfo = warmMetaInfoCache ? new LinkedHashMap<>() : null;

		try {
			for (String srcPacket : sourcePacketNames) {
				Packet packet = packetKeeper.getPacket(getPacketInfo(id, srcPacket, source, process));
				LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
	    				"Unzipping packet");
	        	long start = System.currentTimeMillis();
				InputStream idJsonStream = ZipUtils.unzipAndGetFile(packet.getPacket(), "ID");
				long end = System.currentTimeMillis();
	            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
	    				"Packet unzipped in " + (end - start) + " ms");
				if (idJsonStream != null) {
					LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
		    				"Constructing fields map");
		        	start = System.currentTimeMillis();
					byte[] bytearray = IOUtils.toByteArray(idJsonStream);
					String jsonString = new String(bytearray);
					LinkedHashMap<String, Object> currentIdMap = (LinkedHashMap<String, Object>) mapper
							.readValue(jsonString, LinkedHashMap.class).get(IDENTITY);

					currentIdMap.keySet().stream().forEach(key -> {
						Object value = currentIdMap.get(key);
						if (value != null && (value instanceof Number))
							finalMap.putIfAbsent(key, value);
						else if (value != null && (value instanceof String))
							finalMap.putIfAbsent(key, value.toString().replaceAll("^\"|\"$", ""));
						else {
							try {
								finalMap.putIfAbsent(key,
										value != null ? JsonUtils.javaObjectToJsonString(currentIdMap.get(key)) : null);
							} catch (io.mosip.kernel.core.util.exception.JsonProcessingException e) {
								LOGGER.error(ExceptionUtils.getStackTrace(e));
								throw new GetAllIdentityException(e.getMessage());
							}
						}
					});
					end = System.currentTimeMillis();
		            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
		    				"Fields map constructed in " + (end - start) + " ms");
				}
				// same downloaded packet, so the meta info costs no extra download or decryption
				if (metaInfo != null && !readMetaInfoQuietly(id, packet, metaInfo))
					metaInfo = null;
			}
		} catch (Exception e) {
			LOGGER.error(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					ExceptionUtils.getStackTrace(e));
			if (e instanceof BaseCheckedException) {
				BaseCheckedException ex = (BaseCheckedException) e;
				throw new GetAllIdentityException(ex.getErrorCode(), ex.getErrorText());
			} else if (e instanceof BaseUncheckedException) {
				BaseUncheckedException ex = (BaseUncheckedException) e;
				throw new GetAllIdentityException(ex.getErrorCode(), ex.getErrorText());
			}
			throw new GetAllIdentityException(e.getMessage());
		}

		if (metaInfo != null)
			cacheMetaInfo(id, source, process, metaInfo);
		return finalMap;
	}

	/**
	 * Reads the meta info of an already downloaded packet for the cache. It never throws: if anything
	 * goes wrong the meta info simply is not cached and getMetaInfo reads the packet itself later.
	 *
	 * @return false if the meta info could not be read
	 */
	private boolean readMetaInfoQuietly(String id, Packet packet, Map<String, String> metaInfo) {
		try {
			addMetaInfo(id, packet, metaInfo);
			return true;
		} catch (Exception e) {
			LOGGER.warn(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Meta info not cached, could not be read while reading all fields : " + e.getMessage());
			return false;
		}
	}

	/**
	 * Puts the meta info into the cache entry that PacketReader.getMetaInfo reads, using the key that
	 * method builds, so the later getMetaInfo call for this packet does not download it again.
	 * Never throws; a cache problem must not fail reading the fields.
	 */
	private void cacheMetaInfo(String id, String source, String process, Map<String, String> metaInfo) {
		try {
			Cache cache = cacheManager != null ? cacheManager.getCache(PACKETS_CACHE) : null;
			if (cache == null)
				return;
			StandardEvaluationContext context = new StandardEvaluationContext();
			context.setVariable("id", id);
			context.setVariable("source", source);
			context.setVariable("process", process);
			Object key = META_INFO_CACHE_KEY.getValue(context);
			cache.put(key, metaInfo);
			LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Meta info cached while reading all fields");
		} catch (Exception e) {
			LOGGER.warn(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Meta info not cached : " + e.getMessage());
		}
	}

	@Override
	public String getField(String id, String field, String source, String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"getField :: for - " + field);
		Map<String, Object> allFields = getAll(id, source, process);
		if (allFields != null) {
			Object fieldObj = allFields.get(field);
			return fieldObj != null ? fieldObj.toString() : null;
		}
		return null;
	}

	@Override
	public Map<String, String> getFields(String id, List<String> fields, String source, String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"getFields :: for - " + fields.toString());
		Map<String, String> result = new HashMap<>();
		Map<String, Object> allFields = getAll(id, source, process);
		fields.stream().forEach(
				field -> result.put(field, allFields.get(field) != null ? allFields.get(field).toString() : null));

		return result;
	}

	@Override
	public Document getDocument(String id, String documentName, String source, String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"getDocument :: for - " + documentName);
		try {
			String schemaVersionString = packetReader.getField(id, idSchemaUtils.getIdschemaVersionFromMappingJson(), source, process, false);
			Double schemaVersion = schemaVersionString != null ? Double.valueOf(schemaVersionString) : null;
			String documentString = packetReader.getField(id, documentName, source, process, false);
			if (documentString != null && schemaVersion != null) {
				JSONObject documentMap = new JSONObject(documentString);
				String packetName = idSchemaUtils.getSource(documentName, schemaVersion);
				LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
	    				"Getting packet for document");
	        	long start = System.currentTimeMillis();
				Packet packet = packetKeeper.getPacket(getPacketInfo(id, packetName, source, process));
				long end = System.currentTimeMillis();
	            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id, 
	    				"Packet fetched for document in " + (end - start) + " ms");
	            
				String value = documentMap.has(VALUE) ? documentMap.get(VALUE).toString() : null;
				LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
	    				"Unzipping packet for document");
	        	start = System.currentTimeMillis();
				InputStream documentStream = ZipUtils.unzipAndGetFile(packet.getPacket(), value);
				end = System.currentTimeMillis();
	            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
	    				"Packet for document unzipped in " + (end - start) + " ms");
				if (documentStream != null) {
					Document document = new Document();
					document.setDocument(IOUtils.toByteArray(documentStream));
					document.setValue(value);
					document.setType(documentMap.has(TYPE) ? documentMap.get(TYPE).toString() : null);
					document.setFormat(documentMap.has(FORMAT) ? documentMap.get(FORMAT).toString() : null);
					document.setRefNumber(documentMap.has(REFNUMBER) ? documentMap.get(REFNUMBER).toString() : null);
					return document;
				}
			}
		} catch (Exception e) {
			LOGGER.error(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					ExceptionUtils.getStackTrace(e));
			throw new GetDocumentException(e.getMessage());
		}
		return null;
	}

	@Override
	public BiometricRecord getBiometric(String id, String biometricFieldName, List<String> modalities, String source,
			String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"getBiometric :: for - " + biometricFieldName);
		BiometricRecord biometricRecord = null;
		String packetName = null;
		String fileName = null;
		try {
			String bioString = packetReader.getField(id, biometricFieldName, source, process, false);//(String) idobjectMap.get(biometricFieldName);
			JSONObject biometricMap = null;
			if (bioString != null)
				biometricMap = new JSONObject(bioString);
			if (bioString == null || biometricMap == null || biometricMap.isNull(VALUE)) {
				// biometric file not present in idobject. Search in meta data.
				Map<String, String> metadataMap = getMetaInfo(id, source, process);
				String operationsData = metadataMap.get(META_INFO_OPERATIONS_DATA);
				if (StringUtils.isNotEmpty(operationsData)) {
					JSONArray jsonArray = new JSONArray(operationsData);
					for (int i = 0; i < jsonArray.length(); i++) {
						JSONObject jsonObject = (JSONObject) jsonArray.get(i);
						if (jsonObject.has(LABEL)
								&& jsonObject.get(LABEL).toString().equalsIgnoreCase(biometricFieldName)) {
							packetName = ID;
							fileName = jsonObject.isNull(VALUE) ? null : jsonObject.get(VALUE).toString();
							break;
						}
					}
				}
			} else {
				String idSchemaVersion = packetReader.getField(id,
						idSchemaUtils.getIdschemaVersionFromMappingJson(), source, process, false);
				Double schemaVersion = idSchemaVersion != null ? Double.valueOf(idSchemaVersion) : null;
				packetName = idSchemaUtils.getSource(biometricFieldName, schemaVersion);
				fileName = biometricMap.get(VALUE).toString();
			}

			if (packetName == null || fileName == null)
				return null;

			LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
    				"Getting packet for biometrics");
        	long start = System.currentTimeMillis();
			Packet packet = packetKeeper.getPacket(getPacketInfo(id, packetName, source, process));
			long end = System.currentTimeMillis();
            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id, 
    				"Packet fetched for biometrics in " + (end - start) + " ms");
            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
    				"Unzipping packet for biometrics");
        	start = System.currentTimeMillis();
			InputStream biometrics = ZipUtils.unzipAndGetFile(packet.getPacket(), fileName);
			end = System.currentTimeMillis();
            LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
    				"Packet for biometrics unzipped in " + (end - start) + " ms");
			if (biometrics == null)
				return null;
			BIR bir = CbeffValidator.getBIRFromXML(IOUtils.toByteArray(biometrics));
			biometricRecord = new BiometricRecord();
			if(bir.getOthers() != null) {
				HashMap<String, String> others = new HashMap<>();
				bir.getOthers().entrySet().forEach(e -> {
						others.put(e.getKey(), e.getValue());
				});
				biometricRecord.setOthers(others);
			}
			biometricRecord.setSegments(filterByModalities(modalities, bir.getBirs()));
		} catch (Exception e) {
			LOGGER.error(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					ExceptionUtils.getStackTrace(e));
			if (e instanceof BaseCheckedException) {
				BaseCheckedException ex = (BaseCheckedException) e;
				throw new GetBiometricException(ex.getErrorCode(), ex.getMessage());
			} else if (e instanceof BaseUncheckedException) {
				BaseUncheckedException ex = (BaseUncheckedException) e;
				throw new GetBiometricException(ex.getErrorCode(), ex.getMessage());
			}
			throw new GetBiometricException(e.getMessage());
		}

		return biometricRecord;
	}

	@Override
	public Map<String, String> getMetaInfo(String id, String source, String process) {
		Map<String, String> finalMap = new LinkedHashMap<>();
		String[] sourcePacketNames = packetNames.split(",");

		try {
			for (String packetName : sourcePacketNames) {
				Packet packet = packetKeeper.getPacket(getPacketInfo(id, packetName, source, process));
				addMetaInfo(id, packet, finalMap);
			}
		} catch (Exception e) {
			if (e instanceof BaseCheckedException) {
				BaseCheckedException ex = (BaseCheckedException) e;
				throw new GetAllMetaInfoException(ex.getErrorCode(), ex.getMessage());
			} else if (e instanceof BaseUncheckedException) {
				BaseUncheckedException ex = (BaseUncheckedException) e;
				throw new GetAllMetaInfoException(ex.getErrorCode(), ex.getMessage());
			}
			throw new GetAllMetaInfoException(e.getMessage());
		}
		return finalMap;
	}

	/**
	 * Adds the PACKET_META_INFO identity entries of one downloaded packet to finalMap, keeping the
	 * first value found for a key. Used by getMetaInfo and while reading all fields for the cache.
	 */
	private void addMetaInfo(String id, Packet packet, Map<String, String> finalMap) throws IOException {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"Unzipping packet for meta info");
		long start = System.currentTimeMillis();
		InputStream idJsonStream = ZipUtils.unzipAndGetFile(packet.getPacket(), "PACKET_META_INFO");
		long end = System.currentTimeMillis();
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
				"Packet unzipped for meta info in " + (end - start) + " ms");
		if (idJsonStream != null) {
			LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Constructing fields map for meta info");
			start = System.currentTimeMillis();
			byte[] bytearray = IOUtils.toByteArray(idJsonStream);
			String jsonString = new String(bytearray);
			LinkedHashMap<String, Object> currentIdMap = (LinkedHashMap<String, Object>) mapper
					.readValue(jsonString, LinkedHashMap.class).get(IDENTITY);

			currentIdMap.keySet().stream().forEach(key -> {
				try {
					finalMap.putIfAbsent(key,
							currentIdMap.get(key) != null ? JsonUtils
									.javaObjectToJsonString(currentIdMap.get(key)).replaceAll("^\"|\"$", "")
									: null);
				} catch (io.mosip.kernel.core.util.exception.JsonProcessingException e) {
					throw new GetAllMetaInfoException(e.getMessage());
				}
			});
			end = System.currentTimeMillis();
			LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					"Fields map constructed for meta info in " + (end - start) + " ms");
		}
	}

	@Override
	public List<Map<String, String>> getAuditInfo(String id, String source, String process) {
		LOGGER.info(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id, "getAuditInfo :: enrtry");
		List<Map<String, String>> finalMap = new ArrayList<>();
		String[] sourcePacketNames = packetNames.split(",");
		try {
			for (String srcPacket : sourcePacketNames) {
				Packet packet = packetKeeper.getPacket(getPacketInfo(id, srcPacket, source, process));
				InputStream auditJson = ZipUtils.unzipAndGetFile(packet.getPacket(), "audit");
				if (auditJson != null) {
					byte[] bytearray = IOUtils.toByteArray(auditJson);
					String jsonString = new String(bytearray);
					List<Map<String, String>> currentMap = (List<Map<String, String>>) mapper.readValue(jsonString,
							List.class);
					finalMap.addAll(currentMap);
				}
			}
		} catch (Exception e) {
			LOGGER.error(PacketManagerLogger.SESSIONID, PacketManagerLogger.REGISTRATIONID, id,
					ExceptionUtils.getStackTrace(e));
			if (e instanceof BaseCheckedException) {
				BaseCheckedException ex = (BaseCheckedException) e;
				throw new GetAllIdentityException(ex.getErrorCode(), ex.getMessage());
			} else if (e instanceof BaseUncheckedException) {
				BaseUncheckedException ex = (BaseUncheckedException) e;
				throw new GetAllIdentityException(ex.getErrorCode(), ex.getMessage());
			}
			throw new GetAllIdentityException(e.getMessage());
		}
		return finalMap;
	}

	private PacketInfo getPacketInfo(String id, String packetName, String source, String process) {
		PacketInfo packetInfo = new PacketInfo();
		packetInfo.setId(id);
		packetInfo.setPacketName(packetName);
		packetInfo.setProcess(process);
		packetInfo.setSource(source);
		return packetInfo;
	}

	public List<BIR> filterByModalities(List<String> modalities,
			List<BIR> birList) {
		List<BIR> segments = new ArrayList<>();
		if (CollectionUtils.isEmpty(modalities)) {
			return birList;
		} else {
			// first search modalities in subtype and if not present search in type
			for (BIR bir : birList) {
				if (CollectionUtils.isNotEmpty(bir.getBdbInfo().getSubtype())
						&& isModalityPresentInTypeSubtype(bir.getBdbInfo().getSubtype(), modalities)) {
						segments.add(bir);
				} else {
					for (BiometricType type : bir.getBdbInfo().getType()) {
						if (isModalityPresentInTypeSubtype(Lists.newArrayList(type.value()), modalities))
							segments.add(bir);
					}
				}
			}
		}
			return segments;
	}

	private boolean isModalityPresentInTypeSubtype(List<String> typeSubtype, List<String> modalities) {
		boolean isPresent = false;
		for (String modality : modalities) {
			String[] modalityArray = modality.split(" ");
			if (ArrayUtils.isNotEmpty(modalityArray) && ListUtils.isEqualList(typeSubtype, Arrays.asList(modalityArray)))
				isPresent = true;
		}
		return isPresent;
	}

}
