require 'minitest/autorun'
require 'omniauth'
require 'omniauth-oauth2'
require 'mocha/minitest'
require_relative '../lib/omniauth/strategies/pro_sante_connect'

class TestAccountTakeoverVulnerability < Minitest::Test
  def test_uid_collision
    app = lambda { |env| [200, {}, ["Hello World"]] }
    strategy1 = OmniAuth::Strategies::ProSanteConnect.new(app, "CLIENT_ID", "CLIENT_SECRET")

    # Mock User A
    access_token1 = mock('AccessToken')
    access_token1.stubs(:token).returns("token_A")
    access_token1.stubs(:expires?).returns(false)
    resp1 = mock('response')
    resp1.stubs(:parsed).returns({
      "user" => {"id" => "user_A"},
      "team" => {"id" => "team_A"}
    })
    access_token1.stubs(:get).returns(resp1)
    strategy1.stubs(:access_token).returns(access_token1)

    uid_A = strategy1.uid

    # Mock User B
    strategy2 = OmniAuth::Strategies::ProSanteConnect.new(app, "CLIENT_ID", "CLIENT_SECRET")
    access_token2 = mock('AccessToken')
    access_token2.stubs(:token).returns("token_B")
    access_token2.stubs(:expires?).returns(false)
    resp2 = mock('response')
    resp2.stubs(:parsed).returns({
      "user" => {"id" => "user_B"},
      "team" => {"id" => "team_B"}
    })
    access_token2.stubs(:get).returns(resp2)
    strategy2.stubs(:access_token).returns(access_token2)

    uid_B = strategy2.uid

    puts "UID for User A: #{uid_A.inspect}"
    puts "UID for User B: #{uid_B.inspect}"

    # This PoC is intended to be run AGAINST the vulnerable version to show they are both nil.
    # When run against the fixed version, they should be different.
    refute_equal uid_A, uid_B, "VULNERABILITY DETECTED: Different users have the same UID!"
  end
end
