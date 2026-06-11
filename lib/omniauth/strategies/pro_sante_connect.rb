require 'omniauth/strategies/oauth2'
require 'uri'
require 'rack/utils'

module OmniAuth
  module Strategies
    class ProSanteConnect < OmniAuth::Strategies::OAuth2
      option :name, 'pro-sante-connect'

      option :authorize_options, [:scope, :acr_values, :response_type]

      option :client_options, {
        site: 'https://auth.esw.esante.gouv.fr',
        token_url: '/auth/realms/esante-wallet/protocol/openid-connect/token',
        authorize_url: 'https://wallet.esw.esante.gouv.fr/auth',
      }

      uid { (identity['user']['id'] + '-' + identity['team']['id']) if identity['user'] && identity['team'] }

      info do
        {
          name: identity['user'] ? identity['user']['preferred_username'] : nil,
          email: identity['user'] ? identity['user']['email'] : nil,
          image: identity['user'] ? identity['user']['picture'] : nil,
          team_name: identity['team'] ? identity['team']['name'] : nil,
        }
      end

      def identity
        @identity ||= access_token.get('/auth/realms/esante-wallet/protocol/openid-connect/userinfo').parsed
      end

      def authorize_params
        super.merge(required_options).merge(options_for('authorize'))
      end

      def callback_url
        full_host + script_name + callback_path # Do not include query string
      end

      def required_options
        {
          scope: 'openid scope_all',
          acr_values: 'eidas2',
          response_type: 'code',
        }
      end
    end
  end
end
