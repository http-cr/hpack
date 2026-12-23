module Hpack
  class Error < Exception
  end

  class DecodingError < Error
  end

  class HuffmanError < DecodingError
  end
end
