#!/bin/bash
bundle install --path vendor/bundle > /dev/null 2>&1
bundle exec ruby -Ilib test/poc_account_takeover.rb
