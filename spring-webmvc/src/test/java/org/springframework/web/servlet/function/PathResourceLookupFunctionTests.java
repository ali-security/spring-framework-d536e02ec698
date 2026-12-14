/*
 * Copyright 2002-2020 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.servlet.function;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.handler.PathPatternsTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * @author Arjen Poutsma
 */
class PathResourceLookupFunctionTests {

	@Test
	void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/child/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("org/springframework/web/servlet/function/child/response.txt").getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void notFound() {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/foo.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isFalse();
	}

	@Test
	void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		ServerRequest request = initRequest("GET", "/resources/foo");

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result.isPresent()).isTrue();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}

	@ParameterizedTest  // CVE-2025-41242
	@ValueSource(strings = {
			"ĮĮįsecret%2Etxt",
			"sub/../%25C4%25AE%25C4%25AE%25C4%25AFsecret%25252Etxt",
			"sub/%2e%2e/%25C4%25AE%25C4%25AE%25C4%25AFsecret%25252Etxt"
	})
	void fileSystemResourceLocationWithTraversalRevealedByDecodingNonAsciiCharacters(
			String path, @TempDir Path tempDir) throws Exception {

		// U+012E and U+012F must not be truncated to '.' and '/' while decoding
		// the path for the location.
		Path locationDir = Files.createDirectory(tempDir.resolve("static"));
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		Optional<Resource> result = function.apply(initRequest("GET", "/resources/" + path));
		assertThat(result).isNotPresent();
	}

	@ParameterizedTest  // CVE-2025-41242
	@ValueSource(strings = {
			"%20śpřìńġ.txt",
			"%20%C5%9Bp%C5%99%C3%AC%C5%84%C4%A1.txt"
	})
	void fileSystemResourceLocationWithEncodedNonAsciiFilename(String path, @TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("static"));
		Path file = locationDir.resolve(" śpřìńġ.txt");
		Files.write(file, "file".getBytes(StandardCharsets.UTF_8));
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		Optional<Resource> result = function.apply(initRequest("GET", "/resources/" + path));
		assertThat(result).isPresent();
		assertThat(result.get().getFile()).isEqualTo(file.toFile());
	}

	@Test  // CVE-2025-41242
	void fileSystemResourceLocationWithNonAsciiFilenameNotTruncatedToTraversal(@TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("static"));
		Path file = locationDir.resolve("ĮĮįsecret.txt");
		Files.write(file, "file".getBytes(StandardCharsets.UTF_8));
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		// U+012E and U+012F are kept as is while decoding: the request resolves to
		// the file under the location, never to "../secret.txt" outside of it.
		Optional<Resource> result = function.apply(initRequest("GET", "/resources/ĮĮįsecret%2Etxt"));
		assertThat(result).isPresent();
		assertThat(result.get().getFile()).isEqualTo(file.toFile());
	}

	@Test  // CVE-2025-41242
	void protectedDirectoryRevealedByDecodingNonAsciiCharactersIsRejected(@TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("public"));
		Files.write(locationDir.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));
		Path webInf = Files.createDirectory(locationDir.resolve("WEB-INF"));
		Files.write(webInf.resolve("web.xml"), "secret".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		// A legitimate resource under the location is still served
		assertThat(function.apply(initRequest("GET", "/resources/respons%65.txt"))).isPresent();

		// U+0157 U+0145 U+0142 U+012D U+0149 U+014E U+0146 must not be truncated
		// to "WEB-INF" while decoding the path.
		String protectedDir = "ŗŅłĭŉŎņ";
		assertThat(function.apply(initRequest("GET", "/resources/" + protectedDir + "/web.xm%6C"))).isEmpty();
		assertThat(function.apply(initRequest("GET", "/resources/" + protectedDir + "/web%2Exml"))).isEmpty();
	}

	@Test  // gh-33689
	void encodedPathWithinLocation() throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isPresent();

		File expected = new ClassPathResource("child/response.txt", getClass()).getFile();
		assertThat(result.get().getFile().getCanonicalFile()).isEqualTo(expected.getCanonicalFile());
	}

	@ParameterizedTest  // gh-33689
	@ValueSource(strings = {
			"..%2Fresponse.txt",
			"%2E%2E%2Fresponse.txt",
			"test%2F..%2F..%2Fresponse.txt",
			"..%252Fresponse.txt",
			"%252E%252E%252Fresponse.txt",
			"%2E%2E%252Fresponse.txt",
			"%2F%2F%2E%2E%2F%2F%2E%2E%2Ffunction%2Fresponse.txt"
	})
	void encodedTraversalPathIsRejected(String requestPath) throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/" + requestPath);

		assertThat(function.apply(request)).isEmpty();
	}

	private static Resource fileSystemLocation() throws Exception {
		File dir = new ClassPathResource("org/springframework/web/servlet/function/child/").getFile();
		return new FileSystemResource(dir.getPath() + "/");
	}

	@Test
	void fileSystemResourceEncodedPathTraversal(@TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("static"));
		Files.write(locationDir.resolve("allowed.txt"), "allowed".getBytes(StandardCharsets.UTF_8));
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));

		FileSystemResource location = new FileSystemResource(locationDir.toString() + "/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);

		Optional<Resource> result = function.apply(initRequest("GET", "/resources/allowed.txt"));
		assertThat(result.isPresent()).isTrue();

		result = function.apply(initRequest("GET", "/resources/.%2F%2F..%2Fsecret.txt"));
		assertThat(result.isPresent()).isFalse();
	}

	@ParameterizedTest  // gh-33689
	@ValueSource(strings = {
			"link/%2e%2e/secret.txt",
			"link%2F..%2Fsecret.txt",
			"link%2F%2E%2E%2Fsecret.txt",
			"link/../secret.txt"
	})
	void symbolicLinkTraversalPathIsRejected(String requestPath, @TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("static"));
		Path otherDir = Files.createDirectory(tempDir.resolve("other"));
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		try {
			Files.createSymbolicLink(locationDir.resolve("link"), otherDir);
		}
		catch (IOException | UnsupportedOperationException ex) {
			assumeTrue(false, "Symbolic links not supported: " + ex);
		}
		// The file system resolves "link/.." to the parent of "other", i.e. outside the location
		assumeTrue(new File(locationDir.toFile(), "link/../secret.txt").exists(),
				"File system does not resolve '..' after a symbolic link");

		FileSystemResource location = new FileSystemResource(locationDir.toString() + "/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);

		assertThat(function.apply(initRequest("GET", "/resources/" + requestPath))).isEmpty();
	}

	private ServerRequest initRequest(String httpMethod, String requestUri) {
		return new DefaultServerRequest(
				PathPatternsTestUtils.initRequest(httpMethod, requestUri, true),
				Collections.emptyList());
	}

}
