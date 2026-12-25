require "./spec_helper"
require "yaml"

describe Hpack do
  it "has the version of shard.yml" do
    shard = File.open("#{__DIR__}/../shard.yml") { |file| YAML.parse(file) }
    Hpack::VERSION.should eq(shard["version"].as_s)
  end
end
