# Checks this shard against the recorded sessions of
# https://github.com/http2jp/hpack-test-case.
#
#     crystal run tools/corpus.cr -- PATH_TO_HPACK_TEST_CASE
#
# Decodes the output of every listed implementation, and encodes and decodes the raw
# header lists. Fails if a directory is missing or empty.
require "json"
require "../src/hpack"

private IMPLEMENTATIONS = %w(
  go-hpack
  haskell-http2-linear
  haskell-http2-linear-huffman
  haskell-http2-naive
  haskell-http2-naive-huffman
  haskell-http2-static
  haskell-http2-static-huffman
  nghttp2
  nghttp2-16384-4096
  nghttp2-change-table-size
  node-http2-hpack
  python-hpack
  swift-nio-hpack-huffman
  swift-nio-hpack-plain-text
)

private struct Block
  include JSON::Serializable

  getter headers : Array(Hash(String, String))
  getter header_table_size : Int64?
  getter wire : String?

  def fields : Array({String, String})
    headers.flat_map(&.to_a)
  end
end

private struct Story
  include JSON::Serializable

  getter cases : Array(Block)
end

private def each_story(directory : String, & : Story ->) : Int32
  paths = Dir.glob("#{directory}/story_*.json").sort!
  abort "No stories in #{directory}" if paths.empty?
  paths.sum do |path|
    story = File.open(path) { |file| Story.from_json(file) }
    abort "No cases in #{path}" if story.cases.empty?
    begin
      yield story
    rescue ex
      abort "#{path}: #{ex.message}"
    end
    story.cases.size
  end
end

private def compare(fields : Array(Hpack::HeaderField), expected : Array({String, String}), index : Int32) : Nil
  actual = fields.map(&.to_tuple)
  raise "case #{index}\n  expected #{expected}\n  got      #{actual}" if actual != expected
end

corpus = ARGV[0]? || abort "Usage: corpus PATH_TO_HPACK_TEST_CASE"

IMPLEMENTATIONS.each do |implementation|
  count = each_story(File.join(corpus, implementation)) do |story|
    # Some recorded values end with a space.
    decoder = Hpack::Decoder.new(validate: false)
    story.cases.each_with_index do |block, index|
      block.header_table_size.try { |size| decoder.max_table_size = size }
      wire = block.wire || raise "case #{index} has no wire data"
      compare(decoder.decode(wire.hexbytes), block.fields, index)
    end
  end
  puts "#{implementation}: #{count} blocks"
end

count = each_story(File.join(corpus, "raw-data")) do |story|
  encoder = Hpack::Encoder.new
  decoder = Hpack::Decoder.new
  story.cases.each_with_index do |block, index|
    fields = block.fields.map { |(name, value)| {name, value.strip} }
    compare(decoder.decode(encoder.encode(fields)), fields, index)
  end
end
puts "raw-data: #{count} blocks"
