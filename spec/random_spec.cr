require "./spec_helper"
require "../tools/support/random_headers"

private TABLE_SIZES = [0, 31, 33, 34, 64, 100, 300, 4096, 20_000]

describe "random header blocks" do
  it "round-trip with identical tables on both sides" do
    headers = RandomHeaders.new(Random.new(1))
    random = headers.random
    300.times do
      encoder = Hpack::Encoder.new(max_table_size: TABLE_SIZES.sample(random), huffman: random.next_bool)
      decoder = Hpack::Decoder.new
      20.times do
        random.rand(3).times do
          size = TABLE_SIZES.sample(random)
          encoder.peer_max_table_size = size
          decoder.max_table_size = size
        end
        fields = headers.fields
        decoder.decode(encoder.encode(fields)).map(&.to_tuple).should eq(fields.map(&.to_tuple))
        TableCheck.verify(encoder, decoder)
      end
    end
  end

  it "round-trip with independent encoders and decoders in many fibers" do
    results = Channel(Exception?).new
    {% if Fiber.has_constant?(:ExecutionContext) %}
      {% if Fiber::ExecutionContext.has_constant?(:Parallel) && (flag?(:execution_context) || (compare_versions(Crystal::VERSION, "1.21.0") >= 0 && !flag?(:preview_mt) && !flag?(:without_mt))) %}
        context = Fiber::ExecutionContext::Parallel.new("hpack", 4)
      {% end %}
    {% end %}
    16.times do |seed|
      work = -> do
        headers = RandomHeaders.new(Random.new(seed))
        encoder = Hpack::Encoder.new
        decoder = Hpack::Decoder.new
        200.times do
          fields = headers.fields
          decoded = decoder.decode(encoder.encode(fields))
          raise "Mismatch with seed #{seed}" if decoded.map(&.to_tuple) != fields.map(&.to_tuple)
          Fiber.yield
        end
        results.send(nil)
    rescue ex
      results.send(ex)
      end
      {% if Fiber.has_constant?(:ExecutionContext) %}
        {% if Fiber::ExecutionContext.has_constant?(:Parallel) && (flag?(:execution_context) || (compare_versions(Crystal::VERSION, "1.21.0") >= 0 && !flag?(:preview_mt) && !flag?(:without_mt))) %}
          context.spawn(&work)
        {% else %}
          spawn(&work)
        {% end %}
      {% else %}
        spawn(&work)
      {% end %}
    end
    16.times { results.receive.should be_nil }
  end
end
