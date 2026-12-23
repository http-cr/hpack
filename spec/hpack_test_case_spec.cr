require "json"
require "./spec_helper"

# Official http2jp/hpack-test-case Interop Validation Suite
# Set HPACK_TEST_CASE_DIR=/path/to/hpack-test-case (defaults to /tmp/external_suites/hpack-test-case)
describe "External Validation: http2jp/hpack-test-case" do
  corpus_dir = ENV["HPACK_TEST_CASE_DIR"]? || "/tmp/external_suites/hpack-test-case"

  if Dir.exists?(corpus_dir)
    impl_dirs = [
      "nghttp2",
      "nghttp2-16384-4096",
      "nghttp2-change-table-size",
      "go-hpack",
      "node-http2-hpack",
      "python-hpack",
      "haskell-http2-linear",
      "haskell-http2-linear-huffman",
      "haskell-http2-naive",
      "haskell-http2-naive-huffman",
      "haskell-http2-static",
      "haskell-http2-static-huffman",
      "swift-nio-hpack-huffman",
      "swift-nio-hpack-plain-text",
    ]

    impl_dirs.each do |impl|
      dir = File.join(corpus_dir, impl)
      next unless Dir.exists?(dir)

      it "decodes all stories from #{impl}" do
        stories = Dir.glob(File.join(dir, "story_*.json")).sort
        stories.should_not be_empty

        stories.each do |story_path|
          json = JSON.parse(File.read(story_path))
          decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096, validate_names: false)

          json["cases"].as_a.each do |test_case|
            if hts = test_case["header_table_size"]?.try(&.as_i?)
              decoder.max_table_size = hts
            end

            wire = test_case["wire"].as_s.hexbytes
            expected = Array(Tuple(String, String)).new
            test_case["headers"].as_a.each do |hdr|
              hdr.as_h.each do |k, v|
                expected << {k, v.as_s}
              end
            end

            decoded = decoder.decode_list(wire)
            decoded.should eq(expected), "Mismatch in #{impl}/#{File.basename(story_path)} seqno=#{test_case["seqno"]?}"
          end
        end
      end
    end

    it "round-trips all raw-data stories through Hpack::Encoder and Hpack::Decoder" do
      raw_dir = File.join(corpus_dir, "raw-data")
      stories = Dir.glob(File.join(raw_dir, "story_*.json")).sort
      stories.should_not be_empty

      stories.each do |story_path|
        json = JSON.parse(File.read(story_path))
        encoder = Hpack::Encoder.new(max_dynamic_table_size: 4096, use_huffman: true)
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096, validate_names: false)

        json["cases"].as_a.each do |test_case|
          expected = Array(Tuple(String, String)).new
          test_case["headers"].as_a.each do |hdr|
            hdr.as_h.each do |k, v|
              expected << {k.downcase, v.as_s}
            end
          end

          encoded = encoder.encode(expected)
          decoded = decoder.decode_list(encoded)
          decoded.should eq(expected), "Round-trip mismatch in raw-data/#{File.basename(story_path)}"
        end
      end
    end
  end
end
